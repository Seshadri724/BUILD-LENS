package correlate

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/buildlens/buildlens/pkg/attribution"
	"github.com/buildlens/buildlens/pkg/runschema"
)

const (
	ruleTaintedEgress        = "TAINTED_EGRESS"
	ruleProcessMemoryRead    = "PROCESS_MEMORY_READ"
	ruleInstallScriptEgress  = "INSTALL_SCRIPT_EGRESS"
	ruleEnvExfil             = "ENV_EXFIL"
	ruleCanaryTriggered      = "CANARY_TRIGGERED"
	ruleAllowlistedHostExfil = "ALLOWLISTED_HOST_EXFIL"

	defaultTaintWindow   = 60 * 1e9 // 60 seconds in nanoseconds
	sniCorrelationWindow = 5 * 1e9  // SNI is observed just after TCP connect
	defaultStepName      = "(default)"
)

var defaultKnownBlindSpots = []string{
	"io_uring_unmonitored",
	"udp_egress_unmonitored",
	"in_memory_env_reads_without_file_open",
	"ipc_cross_process_taint",
}

type ScoreOptions struct {
	LockfilePath    string
	TaintWindowNano int64
	AgentHealth     runschema.AgentHealth
	// AllowHosts adds to the built-in install-host list: extra hosts a
	// dependency's install script may contact without tripping
	// INSTALL_SCRIPT_EGRESS (e.g. Puppeteer/Cypress binary mirrors).
	// Compared case-insensitively against bare hostnames/IPs, no wildcards.
	AllowHosts []string
	// CanaryPaths lists explicitly configured decoy credential paths whose
	// access always fires CANARY_TRIGGERED with zero false positives.
	CanaryPaths []string
}

type procKey struct {
	pid     uint32
	startNS uint64
}

type procNode struct {
	PID          uint32
	StartNS      uint64
	PPID         uint32
	Comm         string
	ExePath      string
	Cmdline      string
	Cwd          string
	StepName     string
	ToolCallID   string
	ProcessChain []string
	Attribution  runschema.Attribution
	Tainted      *taintMark
	Agent        string // AI coding agent this process belongs to, if any
	exited       bool
	// envVars holds sensitive environment variable NAMES present at exec
	// (values never captured). Environ is fork-inherited, so children start
	// with the parent's set until their own exec refreshes it.
	envVars []string
	envTS   int64
}

type taintMark struct {
	path       string
	tier       string
	ts         int64
	originPID  uint32
	originComm string
	canary     bool
}

type digestKey struct {
	pkg       runschema.PackageID
	lifecycle string
}

type digestAccum struct {
	pkg       runschema.PackageID
	lifecycle string
	tiers     map[string]struct{}
	hosts     map[string]struct{}
	comms     map[string]struct{}
	connects  int
	// procDests tracks (procKey, dest) pairs seen so run-level send totals
	// are added once per flow per package entry.
	procDests map[string]procKeyDest
}

type procKeyDest struct {
	pk   procKey
	dest string
}

type stepAccum struct {
	envNames       map[string]struct{}
	hostsContacted map[string]struct{}
	sensitiveTiers map[string]struct{}
	packageScripts map[string]struct{}
}

// Score evaluates events deterministically using default options.
func Score(events []runschema.Event) runschema.Manifest {
	return ScoreWithOptions(events, ScoreOptions{})
}

// ScoreWithOptions evaluates events deterministically with ancestor-process taint propagation.
func ScoreWithOptions(events []runschema.Event, opts ScoreOptions) runschema.Manifest {
	// Send totals are per-run aggregates, not points in time: pull them out of
	// the timeline and attach them to findings and digest entries afterwards.
	sentBytes := map[string]uint64{}
	sentBytesStart := map[string]uint64{}
	haveSendTelemetry := false
	lookups := map[string][]runschema.Event{}    // IP -> dns events, by time
	sniLookups := map[string][]runschema.Event{} // IP 5-tuple -> sni events, by time
	sorted := make([]runschema.Event, 0, len(events))
	for _, e := range events {
		if e.Kind == "dns" {
			lookups[e.Dest] = append(lookups[e.Dest], e)
			continue
		}
		if e.Kind == "sni" {
			key := tcpFlowKey(e.Source, e.Dest, e.SourcePort, e.DestPort)
			if key != "" {
				sniLookups[key] = append(sniLookups[key], e)
			}
			continue
		}
		if e.Kind == "send" {
			haveSendTelemetry = true
			if e.StartNS != 0 {
				sentBytesStart[flowKeyStart(e.PID, e.StartNS, e.Dest)] += e.BytesSent
			} else {
				sentBytes[flowKey(e.PID, e.Dest)] += e.BytesSent
			}
			continue
		}
		sorted = append(sorted, e)
	}
	slices.SortFunc(sorted, cmpEvent)
	for _, m := range []map[string][]runschema.Event{lookups, sniLookups} {
		for _, l := range m {
			slices.SortFunc(l, func(a, b runschema.Event) int {
				if n := cmp.Compare(a.TS, b.TS); n != 0 {
					return n
				}
				return strings.Compare(a.Host, b.Host)
			})
		}
	}

	taintWindow := opts.TaintWindowNano
	if taintWindow <= 0 {
		taintWindow = defaultTaintWindow
	}

	procs := map[procKey]*procNode{}
	latestByPID := map[uint32]procKey{}
	dedupKeys := map[string]struct{}{}
	var findings []runschema.Finding
	activity := map[string]*agentLog{}
	digestMap := map[digestKey]*digestAccum{}
	stepMap := map[string]*stepAccum{}

	resolveProcKey := func(pid uint32, startNS uint64) procKey {
		if startNS != 0 {
			return procKey{pid: pid, startNS: startNS}
		}
		if pk, ok := latestByPID[pid]; ok {
			if p := procs[pk]; p != nil && !p.exited {
				return pk
			}
		}
		return procKey{pid: pid, startNS: 0}
	}

	activeParent := func(ppid, selfPID uint32) *procNode {
		if ppid == 0 || ppid == selfPID {
			return nil
		}
		pk, ok := latestByPID[ppid]
		if !ok {
			return nil
		}
		p := procs[pk]
		if p == nil || p.exited {
			return nil
		}
		return p
	}

	logFor := func(p *procNode) *agentLog {
		if p.Agent == "" {
			return nil
		}
		if activity[p.Agent] == nil {
			activity[p.Agent] = &agentLog{files: map[string]struct{}{}, hosts: map[string]struct{}{}, cmds: map[string]struct{}{}}
		}
		return activity[p.Agent]
	}

	digestFor := func(p *procNode) *digestAccum {
		if p.Attribution.IsUnknown() {
			return nil
		}
		dk := digestKey{pkg: p.Attribution.Package, lifecycle: p.Attribution.Lifecycle}
		da := digestMap[dk]
		if da == nil {
			da = &digestAccum{
				pkg:       p.Attribution.Package,
				lifecycle: p.Attribution.Lifecycle,
				tiers:     map[string]struct{}{},
				hosts:     map[string]struct{}{},
				comms:     map[string]struct{}{},
				procDests: map[string]procKeyDest{},
			}
			digestMap[dk] = da
		}
		return da
	}

	stepFor := func(name string) *stepAccum {
		if name == "" {
			name = defaultStepName
		}
		sa := stepMap[name]
		if sa == nil {
			sa = &stepAccum{
				envNames:       map[string]struct{}{},
				hostsContacted: map[string]struct{}{},
				sensitiveTiers: map[string]struct{}{},
				packageScripts: map[string]struct{}{},
			}
			stepMap[name] = sa
		}
		return sa
	}

	emitCanary := func(e runschema.Event, proc *procNode, tier string) {
		dedupKey := fmt.Sprintf("%s|%s|%s|%s|%d|%d", ruleCanaryTriggered, e.Path, proc.Attribution.Package.Name, proc.Comm, proc.PID, proc.StartNS)
		if _, seen := dedupKeys[dedupKey]; seen {
			return
		}
		dedupKeys[dedupKey] = struct{}{}
		chain := proc.ProcessChain
		if len(chain) == 0 {
			chain = []string{proc.Comm}
		}
		ctx := runschema.FindingContext{
			PID:          e.PID,
			Comm:         proc.Comm,
			Path:         e.Path,
			Dest:         e.Dest,
			ProcessChain: chain,
			Cmdline:      proc.Cmdline,
			Cwd:          proc.Cwd,
			Fingerprint:  computeFingerprint(ruleCanaryTriggered, tier, destHost(e.Dest), proc.Attribution.Package.Name),
			Attribution:  proc.Attribution,
			Agent:        proc.Agent,
		}
		fillContextMeta(&ctx, e, proc, true)
		findings = append(findings, runschema.Finding{
			Rule:     ruleCanaryTriggered,
			Severity: "critical",
			Aggregatable: runschema.FindingAgg{
				Package:  proc.Attribution.Package,
				DestHost: destHost(e.Dest),
				FileTier: "canary",
			},
			Context: ctx,
		})
	}

	for _, e := range sorted {
		pk := resolveProcKey(e.PID, e.StartNS)
		proc, exists := procs[pk]
		if !exists {
			chain := []string{e.Comm}
			parent := activeParent(e.PPID, e.PID)
			agent := agentName(e.Comm, e.Cmdline)
			attr := runschema.UnknownAttribution()
			switch {
			case attribution.IsPackageBuildContext(e.Cwd, e.Cmdline):
				// A package's own lifecycle/build script: blame the package,
				// not whatever (npm, pnpm, pip, an AI agent) started it.
				attr = attribution.AttributeProcess(e.Cwd, e.Cmdline, opts.LockfilePath)
				if parent != nil && !parent.Attribution.IsUnknown() && parent.Attribution.Package.Name == attr.Package.Name {
					attr = parent.Attribution // same package; keeps the lifecycle it started in
				}
			case agent != "":
				attr = agentAttribution(agent)
			case parent != nil:
				attr = parent.Attribution
			}
			stepName := e.StepName
			toolCallID := e.ToolCallID
			if parent != nil {
				chain = append(slices.Clone(parent.ProcessChain), e.Comm)
				if agent == "" {
					agent = parent.Agent
				}
				if stepName == "" {
					stepName = parent.StepName
				}
				if toolCallID == "" {
					toolCallID = parent.ToolCallID
				}
			}
			if attr.IsUnknown() && (e.Cwd != "" || e.Cmdline != "") {
				attr = attribution.AttributeProcess(e.Cwd, e.Cmdline, opts.LockfilePath)
			}
			proc = &procNode{
				PID:          e.PID,
				StartNS:      e.StartNS,
				PPID:         e.PPID,
				Comm:         e.Comm,
				ExePath:      e.ExePath,
				Cmdline:      e.Cmdline,
				Cwd:          e.Cwd,
				StepName:     stepName,
				ToolCallID:   toolCallID,
				ProcessChain: chain,
				Attribution:  attr,
				Agent:        agent,
			}
			// Inherit taint from parent if within expiration window.
			if parent != nil && parent.Tainted != nil {
				if (e.TS - parent.Tainted.ts) <= taintWindow {
					proc.Tainted = parent.Tainted
				}
			}
			// Environ is fork-inherited: start with the parent's sensitive
			// names until this process's own exec refreshes them.
			if parent != nil && len(parent.envVars) > 0 {
				if (e.TS - parent.envTS) <= taintWindow {
					proc.envVars = parent.envVars
					proc.envTS = parent.envTS
				}
			}
			procs[pk] = proc
			latestByPID[e.PID] = pk
		} else if e.Kind != "exit" && !proc.exited {
			latestByPID[e.PID] = pk
		}

		if e.Comm != "" {
			proc.Comm = e.Comm
		}
		if e.ExePath != "" {
			proc.ExePath = e.ExePath
		}
		if e.Cmdline != "" {
			proc.Cmdline = e.Cmdline
		}
		if e.Cwd != "" {
			proc.Cwd = e.Cwd
		}
		if e.StepName != "" {
			proc.StepName = e.StepName
		}
		if e.ToolCallID != "" {
			proc.ToolCallID = e.ToolCallID
		}
		if proc.Attribution.IsUnknown() && (proc.Cwd != "" || proc.Cmdline != "") {
			proc.Attribution = attribution.AttributeProcess(proc.Cwd, proc.Cmdline, opts.LockfilePath)
		}

		step := stepFor(proc.StepName)
		if da := digestFor(proc); da != nil && proc.Comm != "" && e.Kind != "exit" {
			da.comms[path.Base(strings.ReplaceAll(proc.Comm, "\\", "/"))] = struct{}{}
		}
		if isPackageLifecycleContext(proc) && e.Kind != "exit" {
			script := proc.Attribution.Package.Name
			if proc.Attribution.Lifecycle != "" {
				script += ":" + proc.Attribution.Lifecycle
			}
			step.packageScripts[script] = struct{}{}
		}

		switch e.Kind {
		case "exit":
			proc.exited = true
			if cur, ok := latestByPID[e.PID]; ok && cur == pk {
				delete(latestByPID, e.PID)
			}

		case "exec":
			if a := agentName(proc.Comm, proc.Cmdline); a != "" && proc.Agent != a {
				proc.Agent = a
				proc.Attribution = agentAttribution(a)
			}
			// execve replaces the environment: refresh from the agent-captured
			// names (already sensitive-filtered; empty means clean). This also
			// clears inherited names — a re-exec without secrets is clean, and
			// recordings that predate capture simply never taint.
			proc.envVars = SensitiveEnvNames(e.EnvNames)
			proc.envTS = e.TS
			for _, n := range proc.envVars {
				step.envNames[n] = struct{}{}
			}
			// Record what the agent ran, not the agent binary itself (its
			// command line is the prompt).
			if l := logFor(proc); l != nil && agentName(proc.Comm, proc.Cmdline) == "" && proc.Cmdline != "" {
				l.addCommand(RedactCommand(proc.Cmdline))
			}
			// If parent exists and child newly execed, inherit parent's taint if valid.
			if parent := activeParent(e.PPID, e.PID); parent != nil {
				if parent.Tainted != nil && (e.TS-parent.Tainted.ts) <= taintWindow {
					proc.Tainted = parent.Tainted
				}
				if proc.Attribution.IsUnknown() && !parent.Attribution.IsUnknown() {
					proc.Attribution = parent.Attribution
				}
				if proc.ToolCallID == "" && parent.ToolCallID != "" {
					proc.ToolCallID = parent.ToolCallID
				}
				if proc.StepName == "" && parent.StepName != "" {
					proc.StepName = parent.StepName
				}
			}
			if e.Canary {
				emitCanary(e, proc, "canary")
			}

		case "open":
			tier := fileTier(e.Path)
			canaryHit := e.Canary || isCanaryPath(e.Path, opts.CanaryPaths)
			if canaryHit {
				if tier == "" {
					tier = "canary"
				}
				emitCanary(e, proc, "canary")
				if l := logFor(proc); l != nil {
					l.files[e.Path] = struct{}{}
				}
				if da := digestFor(proc); da != nil {
					da.tiers["canary"] = struct{}{}
					if tier != "canary" {
						da.tiers[tier] = struct{}{}
					}
				}
				step.sensitiveTiers["canary"] = struct{}{}
				if tier != "canary" {
					step.sensitiveTiers[tier] = struct{}{}
				}
				proc.Tainted = &taintMark{
					path:       e.Path,
					tier:       tier,
					ts:         e.TS,
					originPID:  e.PID,
					originComm: proc.Comm,
					canary:     true,
				}
				if tier != "process_memory" {
					continue
				}
			}
			if tier == "" || (tier == "git_credential" && isGitBinary(proc.Comm, proc.ExePath)) {
				continue
			}
			if tier == "process_memory" {
				if !readsOtherProcess(e.Path, e.PID) {
					continue
				}
				// Self-observation: the agent reads /proc/<pid>/environ at
				// every exec to capture env names. Flagging that would
				// incriminate the observer on every run. The opens stay in
				// the event stream for audit; they just aren't findings.
				if isAgentBinary(proc.Comm, proc.ExePath) {
					continue
				}
				// Scraping another process's memory or environment is the
				// finding on its own; secrets can leave via logs, not just egress.
				dedupKey := fmt.Sprintf("%s|%s|%s|%s", ruleProcessMemoryRead, e.Path, proc.Attribution.Package.Name, proc.Comm)
				if _, seen := dedupKeys[dedupKey]; !seen {
					dedupKeys[dedupKey] = struct{}{}
					chain := proc.ProcessChain
					if len(chain) == 0 {
						chain = []string{proc.Comm}
					}
					ctx := runschema.FindingContext{
						PID:          e.PID,
						Comm:         proc.Comm,
						Path:         e.Path,
						ProcessChain: chain,
						Cmdline:      proc.Cmdline,
						Cwd:          proc.Cwd,
						Fingerprint:  computeFingerprint(ruleProcessMemoryRead, tier, "", proc.Attribution.Package.Name),
						Attribution:  proc.Attribution,
						Agent:        proc.Agent,
					}
					fillContextMeta(&ctx, e, proc, canaryHit)
					findings = append(findings, runschema.Finding{
						Rule:     ruleProcessMemoryRead,
						Severity: "critical",
						Aggregatable: runschema.FindingAgg{
							Package:  proc.Attribution.Package,
							FileTier: tier,
						},
						Context: ctx,
					})
				}
			}
			if l := logFor(proc); l != nil {
				l.files[e.Path] = struct{}{}
			}
			if da := digestFor(proc); da != nil {
				da.tiers[tier] = struct{}{}
			}
			step.sensitiveTiers[tier] = struct{}{}
			proc.Tainted = &taintMark{
				path:       e.Path,
				tier:       tier,
				ts:         e.TS,
				originPID:  e.PID,
				originComm: proc.Comm,
				canary:     canaryHit,
			}

		case "connect":
			ip := destHost(e.Dest)
			// SNI is preferred when an unambiguous handshake is observed near
			// this connect event. DNS covers plaintext and missed handshakes.
			dHost := ip
			sniKey := tcpFlowKey(e.Source, ip, e.SourcePort, e.DestPort)
			if h, found, ambiguous := resolvedSNIHost(sniLookups[sniKey], e.TS); found {
				if !ambiguous {
					dHost = h
				}
			} else if h := resolvedHost(lookups[ip], e.TS); h != "" {
				dHost = h
			}
			if !isLoopback(ip) {
				if l := logFor(proc); l != nil {
					l.hosts[dHost] = struct{}{}
				}
				step.hostsContacted[dHost] = struct{}{}
			}
			if da := digestFor(proc); da != nil {
				da.connects++
				da.hosts[dHost] = struct{}{}
				fk := flowKeyStart(e.PID, proc.StartNS, e.Dest)
				da.procDests[fk] = procKeyDest{pk: pk, dest: e.Dest}
			}
			if e.Canary {
				emitCanary(e, proc, "canary")
			}

			var elapsedNano int64
			if proc.Tainted != nil {
				elapsedNano = max(e.TS-proc.Tainted.ts, 0)
			}
			envVars := freshEnvVars(proc, e.TS, taintWindow)
			isDepRole := isPackageLifecycleContext(proc)
			isAgentRole := proc.Agent != "" || proc.Attribution.Package.Ecosystem == "agent"

			if proc.Tainted == nil || elapsedNano > taintWindow {
				// Role-based living-off-the-allowlist check for untainted
				// third-party dependencies holding fresh sensitive env vars.
				if isDepRole && !isLoopback(ip) && len(envVars) > 0 && isAllowlistedExfilHost(dHost) {
					dedupKey := fmt.Sprintf("%s|%s|%s", ruleAllowlistedHostExfil, dHost, proc.Attribution.Package.Name)
					if _, seen := dedupKeys[dedupKey]; seen {
						continue
					}
					dedupKeys[dedupKey] = struct{}{}
					chain := proc.ProcessChain
					if len(chain) == 0 {
						chain = []string{proc.Comm}
					}
					ctx := runschema.FindingContext{
						PID:          e.PID,
						Comm:         e.Comm,
						Dest:         e.Dest,
						ProcessChain: chain,
						Cmdline:      proc.Cmdline,
						Cwd:          proc.Cwd,
						Fingerprint:  computeFingerprint(ruleAllowlistedHostExfil, "", dHost, proc.Attribution.Package.Name),
						Attribution:  proc.Attribution,
						EnvVars:      slices.Clone(envVars),
						Agent:        proc.Agent,
					}
					fillContextMeta(&ctx, e, proc, e.Canary)
					findings = append(findings, runschema.Finding{
						Rule:     ruleAllowlistedHostExfil,
						Severity: "critical",
						Aggregatable: runschema.FindingAgg{
							Package:  proc.Attribution.Package,
							DestHost: dHost,
						},
						Context: ctx,
					})
					continue
				}

				// No secret read first. Still suspicious if a dependency's install
				// script calls anything but the registry: secrets in env vars
				// leave without ever opening a file.
				if !isInstallScript(proc) || isLoopback(ip) || allowedInstallHost(dHost, opts.AllowHosts) {
					continue
				}
				// An install script holding secret-named variables upgrades the
				// finding: same trigger domain, but the held names are evidence.
				rule := ruleInstallScriptEgress
				if len(envVars) > 0 {
					rule = ruleEnvExfil
				}
				dedupKey := fmt.Sprintf("%s|%s|%s", rule, dHost, proc.Attribution.Package.Name)
				if _, seen := dedupKeys[dedupKey]; seen {
					continue
				}
				dedupKeys[dedupKey] = struct{}{}
				chain := proc.ProcessChain
				if len(chain) == 0 {
					chain = []string{proc.Comm}
				}
				ctx := runschema.FindingContext{
					PID:          e.PID,
					Comm:         e.Comm,
					Dest:         e.Dest,
					ProcessChain: chain,
					Cmdline:      proc.Cmdline,
					Cwd:          proc.Cwd,
					Fingerprint:  computeFingerprint(rule, "", dHost, proc.Attribution.Package.Name),
					Attribution:  proc.Attribution,
					Agent:        proc.Agent,
				}
				if rule == ruleEnvExfil {
					ctx.EnvVars = slices.Clone(envVars)
				}
				fillContextMeta(&ctx, e, proc, e.Canary)
				// Untainted install script with no sensitive env vars is a lower-confidence
				// signal (often legitimate binary mirrors like Puppeteer or Prisma).
				severity := "medium"
				if rule == ruleEnvExfil {
					severity = "high"
				}
				findings = append(findings, runschema.Finding{
					Rule:     rule,
					Severity: severity,
					Aggregatable: runschema.FindingAgg{
						Package:  proc.Attribution.Package,
						DestHost: dHost,
					},
					Context: ctx,
				})
				continue
			}

			if proc.Agent != "" && proc.Attribution.Package.Ecosystem == "agent" &&
				(isModelHost(dHost) || (isGitBinary(proc.Comm, proc.ExePath) && dHost == "github.com")) {
				// An agent sends what it reads to its model API by design, and
				// pushes its work with git, where it's reviewable in the diff.
				// Both show in the activity report; anywhere else is a finding,
				// including api.github.com (a comment or gist carrying the secret).
				continue
			}

			rule := ruleTaintedEgress
			if isCredentialTier(proc.Tainted.tier) && isAllowlistedExfilHost(dHost) && (isDepRole || isAgentRole) {
				rule = ruleAllowlistedHostExfil
			}
			elapsedMS := elapsedNano / 1e6

			dedupKey := fmt.Sprintf("%s|%s|%s|%s|%s", rule, proc.Tainted.path, dHost, proc.Attribution.Package.Name, proc.Comm)
			if _, seen := dedupKeys[dedupKey]; seen {
				continue
			}
			dedupKeys[dedupKey] = struct{}{}

			fingerprint := computeFingerprint(rule, proc.Tainted.tier, dHost, proc.Attribution.Package.Name)

			chain := proc.ProcessChain
			if len(chain) == 0 {
				chain = []string{proc.Comm}
			}

			ctx := runschema.FindingContext{
				PID:          e.PID,
				Comm:         e.Comm,
				Path:         proc.Tainted.path,
				Dest:         e.Dest,
				ProcessChain: chain,
				Cmdline:      proc.Cmdline,
				Cwd:          proc.Cwd,
				Fingerprint:  fingerprint,
				Attribution:  proc.Attribution,
				Agent:        proc.Agent,
			}
			if rule == ruleAllowlistedHostExfil && len(envVars) > 0 {
				ctx.EnvVars = slices.Clone(envVars)
			}
			fillContextMeta(&ctx, e, proc, proc.Tainted.canary || e.Canary)

			findings = append(findings, runschema.Finding{
				Rule:     rule,
				Severity: "critical",
				Aggregatable: runschema.FindingAgg{
					Package:   proc.Attribution.Package,
					DestHost:  dHost,
					FileTier:  proc.Tainted.tier,
					ElapsedMS: elapsedMS,
				},
				Context: ctx,
			})
		}
	}

	if haveSendTelemetry {
		for i := range findings {
			if findings[i].Context.Dest == "" {
				continue // no egress in this finding, so nothing was sent
			}
			n := lookupSentBytes(sentBytes, sentBytesStart, findings[i].Context.PID, findings[i].Context.StartNS, findings[i].Context.Dest)
			findings[i].Aggregatable.BytesSent = &n
		}
	}

	slices.SortFunc(findings, cmpFinding)

	health := opts.AgentHealth
	if len(health.Coverage.KnownBlindSpots) == 0 {
		health.Coverage.KnownBlindSpots = slices.Clone(defaultKnownBlindSpots)
	}

	status := "clean"
	if health.Degraded || health.EventsDropped > 0 {
		status = "degraded"
	} else if len(findings) > 0 {
		status = "findings"
	}

	return runschema.Manifest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Status:         status,
		EventCount:     len(events),
		AgentHealth:    health,
		Findings:       findings,
		Agents:         agentActivities(activity),
		Digest:         buildDigest(digestMap, sentBytes, sentBytesStart),
		StepEnvs:       buildStepEnvs(stepMap),
	}
}

func fillContextMeta(ctx *runschema.FindingContext, e runschema.Event, proc *procNode, canary bool) {
	if proc.StartNS != 0 {
		ctx.StartNS = proc.StartNS
	} else {
		ctx.StartNS = e.StartNS
	}
	if proc.ExePath != "" {
		ctx.ExePath = proc.ExePath
	} else {
		ctx.ExePath = e.ExePath
	}
	if e.StepName != "" {
		ctx.StepName = e.StepName
	} else {
		ctx.StepName = proc.StepName
	}
	if e.ToolCallID != "" {
		ctx.ToolCallID = e.ToolCallID
	} else {
		ctx.ToolCallID = proc.ToolCallID
	}
	ctx.Canary = canary
}

func lookupSentBytes(sentBytes, sentBytesStart map[string]uint64, pid uint32, startNS uint64, dest string) uint64 {
	if startNS != 0 {
		if n, ok := sentBytesStart[flowKeyStart(pid, startNS, dest)]; ok {
			return n
		}
	}
	return sentBytes[flowKey(pid, dest)]
}

func flowKey(pid uint32, dest string) string {
	return fmt.Sprintf("%d|%s", pid, dest)
}

func flowKeyStart(pid uint32, startNS uint64, dest string) string {
	return fmt.Sprintf("%d|%d|%s", pid, startNS, dest)
}

func tcpFlowKey(sourceIP, destIP string, sourcePort, destinationPort uint16) string {
	if sourceIP == "" || destIP == "" || sourcePort == 0 || destinationPort == 0 {
		return ""
	}
	return fmt.Sprintf("%s|%s|%d|%d", sourceIP, destIP, sourcePort, destinationPort)
}

func computeFingerprint(rule, tier, host, pkg string) string {
	h := sha256.New()
	h.Write([]byte(rule + "|" + tier + "|" + host + "|" + pkg))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func eventKindRank(kind string) int {
	switch kind {
	case "exec":
		return 0
	case "open":
		return 1
	case "connect":
		return 2
	case "wouldblock":
		return 3
	case "exit":
		return 4
	default:
		return 5
	}
}

func cmpEvent(a, b runschema.Event) int {
	if n := cmp.Compare(a.TS, b.TS); n != 0 {
		return n
	}
	if n := cmp.Compare(a.PID, b.PID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.StartNS, b.StartNS); n != 0 {
		return n
	}
	if n := cmp.Compare(eventKindRank(a.Kind), eventKindRank(b.Kind)); n != 0 {
		return n
	}
	if n := strings.Compare(a.Kind, b.Kind); n != 0 {
		return n
	}
	if n := strings.Compare(a.Path, b.Path); n != 0 {
		return n
	}
	if n := strings.Compare(a.Dest, b.Dest); n != 0 {
		return n
	}
	if n := strings.Compare(a.ExePath, b.ExePath); n != 0 {
		return n
	}
	if n := strings.Compare(a.StepName, b.StepName); n != 0 {
		return n
	}
	if n := strings.Compare(a.ToolCallID, b.ToolCallID); n != 0 {
		return n
	}
	return strings.Compare(a.Cmdline, b.Cmdline)
}

func cmpFinding(a, b runschema.Finding) int {
	if n := strings.Compare(a.Rule, b.Rule); n != 0 {
		return n
	}
	if n := strings.Compare(a.Aggregatable.DestHost, b.Aggregatable.DestHost); n != 0 {
		return n
	}
	if n := cmp.Compare(a.Context.PID, b.Context.PID); n != 0 {
		return n
	}
	if n := cmp.Compare(a.Context.StartNS, b.Context.StartNS); n != 0 {
		return n
	}
	if n := strings.Compare(a.Context.Path, b.Context.Path); n != 0 {
		return n
	}
	return strings.Compare(a.Context.StepName, b.Context.StepName)
}

func fileTier(pathStr string) string {
	lower := strings.ToLower(pathStr)

	// Safe templates and non-secret examples are never credential-bearing
	if strings.HasSuffix(lower, ".example") ||
		strings.HasSuffix(lower, ".sample") ||
		strings.HasSuffix(lower, ".template") ||
		strings.HasSuffix(lower, ".test") {
		return ""
	}

	switch {
	// Another process's memory or environment: how the tj-actions payload
	// pulled every secret out of Runner.Worker.
	case strings.HasPrefix(lower, "/proc/") && (strings.HasSuffix(lower, "/mem") || strings.HasSuffix(lower, "/environ")):
		return "process_memory"
	case strings.Contains(lower, ".env"):
		return "env"
	case strings.Contains(lower, ".npmrc") || strings.Contains(lower, ".yarnrc") || strings.Contains(lower, "pip.conf"):
		return "package_token"
	case strings.Contains(lower, ".aws/credentials") || strings.Contains(lower, ".aws/config"):
		return "cloud_credential"
	case strings.Contains(lower, ".ssh/id_") || strings.Contains(lower, ".ssh/authorized_keys"):
		return "ssh_key"
	case strings.Contains(lower, ".netrc") || strings.Contains(lower, ".git-credentials") || strings.Contains(lower, ".gitconfig") ||
		strings.Contains(lower, ".git/config"): // actions/checkout persists GITHUB_TOKEN here
		return "git_credential"
	case strings.Contains(lower, "/etc/shadow") || strings.Contains(lower, "/etc/security"):
		return "system_auth"
	case isRunnerEnvFile(lower):
		return "runner_env"
	default:
		return ""
	}
}

func isCredentialTier(tier string) bool {
	switch tier {
	case "env", "package_token", "cloud_credential", "ssh_key", "git_credential", "runner_env":
		return true
	default:
		return false
	}
}

func isCanaryPath(p string, canaryPaths []string) bool {
	if p == "" {
		return false
	}
	norm := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	lowerBase := strings.ToLower(path.Base(norm))
	if strings.Contains(lowerBase, "bl_canary") {
		return true
	}
	for _, cp := range canaryPaths {
		trimmed := strings.TrimSpace(cp)
		if trimmed == "" {
			continue
		}
		normCP := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
		if !strings.Contains(normCP, "/") {
			if strings.EqualFold(path.Base(norm), normCP) {
				return true
			}
			continue
		}
		if norm == normCP {
			return true
		}
	}
	return false
}

// isRunnerEnvFile matches CI runner temp env files, where step secrets also
// live on disk (GitHub Actions: $RUNNER_TEMP/_runner_file_commands/add_env_*,
// github_env_*). Reading one taints like reading a .env. Pure in-memory
// process.env reads still open no file and stay blind — see README.
func isRunnerEnvFile(lower string) bool {
	base := lower[strings.LastIndex(lower, "/")+1:]
	if strings.HasSuffix(base, ".env.sh") {
		return true
	}
	if !strings.Contains(lower, "_temp") {
		return false
	}
	return strings.Contains(base, "env") || strings.Contains(lower, "_runner_file_commands")
}

// isGit reports legacy comm-only git matching when exe_path is absent (v1 fixtures).
func isGit(comm string) bool {
	return comm == "git" || strings.HasPrefix(comm, "git-")
}

// isGitBinary verifies git executable identity when exePath is populated so a
// spoofed binary such as /tmp/git is never exempted.
func isGitBinary(comm, exePath string) bool {
	if exePath == "" {
		return isGit(comm)
	}
	clean := path.Clean(strings.ReplaceAll(exePath, "\\", "/"))
	if strings.Contains(clean, " (deleted)") {
		return false
	}
	if comm != "" && !isGit(comm) {
		return false
	}
	switch clean {
	case "/usr/bin/git",
		"/bin/git",
		"/usr/local/bin/git",
		"/opt/homebrew/bin/git",
		"/usr/lib/git-core/git",
		"/usr/libexec/git-core/git",
		"/usr/local/libexec/git-core/git",
		"/opt/homebrew/libexec/git-core/git":
		return true
	}
	dir := path.Dir(clean)
	base := path.Base(clean)
	if !strings.HasPrefix(base, "git-") {
		return false
	}
	switch dir {
	case "/usr/bin",
		"/usr/local/bin",
		"/opt/homebrew/bin",
		"/usr/lib/git-core",
		"/usr/libexec/git-core",
		"/usr/local/libexec/git-core",
		"/opt/homebrew/libexec/git-core":
		return true
	}
	return false
}

// isAgentBinary verifies bl-agent executable identity when exePath is populated
// so a spoofed binary such as /tmp/bl-agent is never exempted.
func isAgentBinary(comm, exePath string) bool {
	if exePath == "" {
		return comm == "bl-agent"
	}
	clean := path.Clean(strings.ReplaceAll(exePath, "\\", "/"))
	if strings.Contains(clean, " (deleted)") {
		return false
	}
	if comm != "" && comm != "bl-agent" {
		return false
	}
	if path.Base(clean) != "bl-agent" {
		return false
	}
	if strings.HasPrefix(clean, "/tmp/") ||
		strings.HasPrefix(clean, "/var/tmp/") ||
		strings.HasPrefix(clean, "/dev/shm/") ||
		strings.Contains(clean, "/node_modules/") {
		return false
	}
	switch clean {
	case "/usr/local/bin/bl-agent",
		"/usr/bin/bl-agent",
		"/opt/buildlens/bl-agent",
		"/opt/buildlens/bin/bl-agent":
		return true
	}
	return strings.HasSuffix(clean, "/action/bin/linux-amd64/bl-agent") ||
		strings.HasSuffix(clean, "/action/bin/linux-arm64/bl-agent")
}

// readsOtherProcess reports whether a /proc/<pid>/... path names a process other
// than the reader. Reading your own environ is no worse than having the env.
func readsOtherProcess(pathStr string, pid uint32) bool {
	parts := strings.Split(pathStr, "/") // "", "proc", "<pid>", ...
	if len(parts) < 3 {
		return false
	}
	target := parts[2]
	return target != "self" && target != "thread-self" && target != fmt.Sprint(pid)
}

// isInstallScript reports a dependency's install-time code. npm runs every
// lifecycle script with its cwd set to the package's own node_modules folder.
func isInstallScript(p *procNode) bool {
	if p.Attribution.IsUnknown() || p.Attribution.Package.Ecosystem == "agent" {
		return false
	}
	switch p.Attribution.Lifecycle {
	case "preinstall", "install", "postinstall":
		return true
	}
	return strings.Contains(filepath.ToSlash(p.Cwd), "node_modules/")
}

// isPackageLifecycleContext reports any third-party dependency lifecycle or
// build/test context (npm, pnpm, yarn, pip, uv).
func isPackageLifecycleContext(p *procNode) bool {
	if p.Attribution.IsUnknown() || p.Attribution.Package.Ecosystem == "agent" {
		return false
	}
	switch p.Attribution.Lifecycle {
	case "preinstall", "install", "postinstall", "build", "test":
		return true
	}
	return attribution.IsPackageBuildContext(p.Cwd, p.Cmdline)
}

// freshEnvVars reports the process's sensitive environment names when the
// capture is still within the taint window; stale or absent sets yield nil.
func freshEnvVars(p *procNode, now, taintWindow int64) []string {
	if len(p.envVars) == 0 || (now-p.envTS) > taintWindow {
		return nil
	}
	return p.envVars
}

// installHosts are where install scripts legitimately fetch packages, prebuilt
// binaries and node-gyp headers. Extra hosts come from ScoreOptions.AllowHosts
// (the `allow-hosts` Action input) for packages like Puppeteer/Cypress that
// download binaries from their own mirrors.
var installHosts = []string{
	"registry.npmjs.org", "registry.yarnpkg.com", "npm.pkg.github.com",
	"github.com", "codeload.github.com", "objects.githubusercontent.com",
	"release-assets.githubusercontent.com", "nodejs.org",
	"pypi.org", "files.pythonhosted.org",
}

func allowedInstallHost(host string, extra []string) bool {
	h := normalizeHost(host)
	if slices.Contains(installHosts, h) {
		return true
	}
	for _, e := range extra {
		if normalizeHost(e) == h {
			return true
		}
	}
	return false
}

// isAllowlistedExfilHost reports shared, allowlisted platform hosts commonly
// abused for living-off-the-allowlist credential exfiltration.
func isAllowlistedExfilHost(host string) bool {
	h := normalizeHost(host)
	switch h {
	case "api.github.com",
		"gist.github.com",
		"gist.githubusercontent.com",
		"registry.npmjs.org",
		"hooks.slack.com",
		"discord.com",
		"discordapp.com",
		"storage.googleapis.com",
		"s3.amazonaws.com":
		return true
	}
	return strings.HasSuffix(h, ".workers.dev") || h == "workers.dev"
}

// normalizeHost lowercases, trims spaces and strips an optional :port so
// user-supplied entries like "CDN.example.com:443" match bare dest hosts.
func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	return strings.TrimSuffix(h, ".")
}

func isLoopback(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLoopback()
}

// resolvedHost is the name from the latest lookup of this IP before the connect.
// Lookups are stamped with kernel arrival time, so a later lookup of the same IP
// (another process resolving a name) never relabels an earlier connect.
func resolvedHost(lookups []runschema.Event, ts int64) string {
	host := ""
	for _, l := range lookups {
		if l.TS > ts {
			break
		}
		host = l.Host
	}
	return host
}

// resolvedSNIHost accepts a ClientHello observed shortly before or after the
// connect event. Packet capture sees the TLS handshake after TCP connect();
// the exact 5-tuple plus a short time window avoids assigning one connection's
// SNI to another connection sharing a CDN address. Reused tuples with
// conflicting names are treated as ambiguous.
func resolvedSNIHost(events []runschema.Event, ts int64) (host string, found, ambiguous bool) {
	var candidate string
	for _, e := range events {
		delta := e.TS - ts
		if delta < 0 {
			delta = -delta
		}
		if delta > sniCorrelationWindow {
			continue
		}
		found = true
		if candidate == "" {
			candidate = e.Host
			continue
		}
		if e.Host != candidate {
			return "", true, true
		}
	}
	return candidate, found, false
}

func destHost(dest string) string {
	if host, _, err := net.SplitHostPort(dest); err == nil {
		return host
	}
	if strings.HasPrefix(dest, "[") && strings.HasSuffix(dest, "]") {
		return strings.Trim(dest, "[]")
	}
	return dest
}

// LoadJSONL reads spike or schema JSONL. Spike's TAINTED_EGRESS rows are
// ignored — findings are always recomputed.
func LoadJSONL(r io.Reader) ([]runschema.Event, error) {
	dec := json.NewDecoder(r)
	var out []runschema.Event
	for {
		var rec map[string]any
		if err := dec.Decode(&rec); err != nil {
			if err == io.EOF {
				return out, nil
			}
			return nil, err
		}
		kind, _ := rec["kind"].(string)
		if kind == "" {
			kind, _ = rec["type"].(string)
		}
		if kind == "" || kind == "TAINTED_EGRESS" {
			continue
		}
		if kind != "exec" && kind != "open" && kind != "connect" && kind != "send" && kind != "dns" && kind != "sni" && kind != "wouldblock" && kind != "exit" {
			continue
		}
		ev := runschema.Event{Kind: kind}
		if ts, ok := rec["ts"].(float64); ok {
			ev.TS = int64(ts)
		}
		if pid, ok := rec["pid"].(float64); ok {
			ev.PID = uint32(pid)
		}
		if ppid, ok := rec["ppid"].(float64); ok {
			ev.PPID = uint32(ppid)
		}
		if comm, ok := rec["comm"].(string); ok {
			ev.Comm = comm
		}
		if p, ok := rec["path"].(string); ok {
			ev.Path = p
		}
		if dest, ok := rec["dest"].(string); ok {
			ev.Dest = dest
		}
		if source, ok := rec["source"].(string); ok {
			ev.Source = source
		}
		if port, ok := rec["source_port"].(float64); ok && port >= 0 && port <= 65535 {
			ev.SourcePort = uint16(port)
		}
		if port, ok := rec["dest_port"].(float64); ok && port >= 0 && port <= 65535 {
			ev.DestPort = uint16(port)
		} else if _, port, err := net.SplitHostPort(ev.Dest); err == nil {
			if n, err := strconv.ParseUint(port, 10, 16); err == nil {
				ev.DestPort = uint16(n)
			}
		}
		if host, ok := rec["host"].(string); ok {
			ev.Host = host
		}
		if cmdline, ok := rec["cmdline"].(string); ok {
			ev.Cmdline = cmdline
		}
		if cwd, ok := rec["cwd"].(string); ok {
			ev.Cwd = cwd
		}
		if n, ok := rec["bytes_sent"].(float64); ok {
			ev.BytesSent = uint64(n)
		}
		if rawNames, ok := rec["env_names"].([]any); ok {
			for _, rn := range rawNames {
				if s, ok := rn.(string); ok && s != "" {
					ev.EnvNames = append(ev.EnvNames, s)
				}
			}
		}
		if n, ok := rec["start_ns"].(float64); ok && n >= 0 {
			ev.StartNS = uint64(n)
		}
		if exePath, ok := rec["exe_path"].(string); ok {
			ev.ExePath = exePath
		}
		if n, ok := rec["exe_inode"].(float64); ok && n >= 0 {
			ev.ExeInode = uint64(n)
		}
		if n, ok := rec["exe_dev"].(float64); ok && n >= 0 {
			ev.ExeDev = uint64(n)
		}
		if stepName, ok := rec["step_name"].(string); ok {
			ev.StepName = stepName
		}
		if toolCallID, ok := rec["tool_call_id"].(string); ok {
			ev.ToolCallID = toolCallID
		}
		if canary, ok := rec["canary"].(bool); ok {
			ev.Canary = canary
		}
		out = append(out, ev)
	}
}

func LoadJSONLFile(pathStr string) ([]runschema.Event, error) {
	if pathStr == "" {
		return nil, os.ErrNotExist
	}
	f, err := os.Open(pathStr)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return LoadJSONL(f)
}

// ByteBucket maps a raw byte count into a coarse privacy-safe bucket for
// cross-run behavior digests.
func ByteBucket(n uint64) string {
	switch {
	case n == 0:
		return "0"
	case n <= 1024:
		return "1-1KB"
	case n <= 10*1024:
		return "1KB-10KB"
	case n <= 100*1024:
		return "10KB-100KB"
	case n <= 1024*1024:
		return "100KB-1MB"
	default:
		return ">1MB"
	}
}

func buildDigest(digestMap map[digestKey]*digestAccum, sentBytes, sentBytesStart map[string]uint64) *runschema.BehaviorDigest {
	entries := make([]runschema.BehaviorEntry, 0, len(digestMap))
	for _, da := range digestMap {
		var totalBytes uint64
		for _, fd := range da.procDests {
			totalBytes += lookupSentBytes(sentBytes, sentBytesStart, fd.pk.pid, fd.pk.startNS, fd.dest)
		}
		entries = append(entries, runschema.BehaviorEntry{
			Package:         da.pkg,
			Lifecycle:       da.lifecycle,
			FileTiers:       sortedKeysOrNil(da.tiers),
			DestHosts:       sortedKeysOrNil(da.hosts),
			ByteBucket:      ByteBucket(totalBytes),
			SubprocessComms: sortedKeysOrNil(da.comms),
			Connects:        da.connects,
		})
	}
	slices.SortFunc(entries, func(a, b runschema.BehaviorEntry) int {
		if n := strings.Compare(a.Package.Ecosystem, b.Package.Ecosystem); n != 0 {
			return n
		}
		if n := strings.Compare(a.Package.Name, b.Package.Name); n != 0 {
			return n
		}
		if n := strings.Compare(a.Package.Version, b.Package.Version); n != 0 {
			return n
		}
		if n := strings.Compare(a.Package.IntegrityHash, b.Package.IntegrityHash); n != 0 {
			return n
		}
		return strings.Compare(a.Lifecycle, b.Lifecycle)
	})
	return &runschema.BehaviorDigest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Entries:        entries,
	}
}

func buildStepEnvs(stepMap map[string]*stepAccum) []runschema.StepEnvSnapshot {
	if len(stepMap) == 0 {
		return nil
	}
	out := make([]runschema.StepEnvSnapshot, 0, len(stepMap))
	for name, sa := range stepMap {
		out = append(out, runschema.StepEnvSnapshot{
			StepName:       name,
			EnvNames:       sortedKeysOrNil(sa.envNames),
			HostsContacted: sortedKeysOrNil(sa.hostsContacted),
			SensitiveTiers: sortedKeysOrNil(sa.sensitiveTiers),
			PackageScripts: sortedKeysOrNil(sa.packageScripts),
		})
	}
	slices.SortFunc(out, func(a, b runschema.StepEnvSnapshot) int {
		return strings.Compare(a.StepName, b.StepName)
	})
	return out
}

// agentName recognizes an AI coding agent from its process name or command
// line. Package managers are skipped so `npm i -g @anthropic-ai/claude-code`
// isn't mistaken for the agent; `npx` still spawns the agent's own node process.
func agentName(comm, cmdline string) string {
	switch comm {
	case "npm", "npx", "yarn", "pnpm":
		return ""
	}
	c := strings.ToLower(cmdline)
	switch {
	case comm == "claude" || strings.Contains(c, "@anthropic-ai/claude-code"):
		return "claude-code"
	case comm == "codex" || strings.Contains(c, "@openai/codex"):
		return "codex"
	case comm == "gemini" || strings.Contains(c, "@google/gemini-cli"):
		return "gemini-cli"
	case comm == "copilot" || strings.Contains(c, "@github/copilot"):
		return "copilot"
	case comm == "cursor-agent":
		return "cursor-agent"
	}
	return ""
}

func agentAttribution(agent string) runschema.Attribution {
	return runschema.Attribution{
		Package:    runschema.PackageID{Ecosystem: "agent", Name: agent},
		Confidence: "probable",
		Lifecycle:  "agent",
	}
}

// isModelHost reports the model APIs agents send their context to.
func isModelHost(host string) bool {
	h := strings.ToLower(host)
	for _, d := range []string{"anthropic.com", "openai.com", "githubcopilot.com"} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return h == "chatgpt.com" || h == "generativelanguage.googleapis.com"
}

const maxAgentCommands = 50

type agentLog struct {
	commands []string
	omitted  int
	cmds     map[string]struct{}
	files    map[string]struct{}
	hosts    map[string]struct{}
}

func (l *agentLog) addCommand(cmd string) {
	if _, seen := l.cmds[cmd]; seen {
		return
	}
	l.cmds[cmd] = struct{}{}
	if len(l.commands) >= maxAgentCommands {
		l.omitted++
		return
	}
	l.commands = append(l.commands, cmd)
}

func agentActivities(activity map[string]*agentLog) []runschema.AgentActivity {
	var out []runschema.AgentActivity
	for name, l := range activity {
		out = append(out, runschema.AgentActivity{
			Agent:           name,
			Commands:        append([]string{}, l.commands...),
			CommandsOmitted: l.omitted,
			SecretFiles:     sortedKeys(l.files),
			Hosts:           sortedKeys(l.hosts),
		})
	}
	slices.SortFunc(out, func(a, b runschema.AgentActivity) int { return strings.Compare(a.Agent, b.Agent) })
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func sortedKeysOrNil(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	return sortedKeys(m)
}

var (
	rePEM         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]+PRIVATE KEY-----|$)`)
	reURLCreds    = regexp.MustCompile(`(://[^/\s:@]+:)[^@\s/]+(@)`)
	reBearer      = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[^\s'"]+`)
	reTokenEq     = regexp.MustCompile(`(?i)(--(?:token|api[-_]?key|password|secret|auth[-_]?token)=)[^\s'"]+`)
	reTokenArg    = regexp.MustCompile(`(?i)(--token\s+)[^\s'"\-][^\s'"]*`)
	reKnownTokens = regexp.MustCompile(strings.Join([]string{
		`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,
		`\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b`,
		`\bnpm_[A-Za-z0-9]{16,}\b`,
		`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`,
		`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b`,
		`\bsk-(?:ant-)?[A-Za-z0-9_\-]{12,}\b`,
		`\bAIza[0-9A-Za-z_\-]{20,}\b`,
		`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*`,
	}, "|"))
	// secretLike matches long unbroken runs typical of tokens and keys.
	secretLike = regexp.MustCompile(`[A-Za-z0-9_\-+=]{20,}`)
)

// RedactCommand scrubs known credential/token formats and high-entropy secret
// runs before a command line is persisted or displayed.
func RedactCommand(cmd string) string {
	s := rePEM.ReplaceAllString(cmd, "***")
	s = reURLCreds.ReplaceAllString(s, "${1}***${2}")
	s = reBearer.ReplaceAllString(s, "${1}***")
	s = reTokenEq.ReplaceAllString(s, "${1}***")
	s = reTokenArg.ReplaceAllString(s, "${1}***")
	s = reKnownTokens.ReplaceAllString(s, "***")
	s = secretLike.ReplaceAllStringFunc(s, func(tok string) string {
		if isHighEntropyToken(tok) {
			return "***"
		}
		return tok
	})
	if len(s) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

func isHighEntropyToken(tok string) bool {
	var hasLower, hasUpper, hasDigit, hasSym bool
	counts := map[rune]int{}
	n := 0
	for _, r := range tok {
		counts[r]++
		n++
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	if n < 20 {
		return false
	}
	classes := 0
	for _, ok := range []bool{hasLower, hasUpper, hasDigit, hasSym} {
		if ok {
			classes++
		}
	}
	if classes < 2 {
		return false
	}
	// Preserve ordinary readable kebab-case / snake_case identifiers
	// (e.g., buildlens-evidence-receipt, 02_allowlisted_host_exfil).
	if isReadableIdentifier(tok) {
		return false
	}
	var entropy float64
	nf := float64(n)
	for _, c := range counts {
		p := float64(c) / nf
		entropy -= p * math.Log2(p)
	}
	return entropy >= 3.5
}

func isReadableIdentifier(tok string) bool {
	if strings.ContainsAny(tok, "+=") {
		return false
	}
	parts := strings.FieldsFunc(tok, func(r rune) bool {
		return r == '-' || r == '_'
	})
	if len(parts) < 2 {
		return false
	}
	words, numeric := 0, 0
	for _, p := range parts {
		if p == "" {
			return false
		}
		allLower, allDigit := true, true
		for _, r := range p {
			if r < 'a' || r > 'z' {
				allLower = false
			}
			if r < '0' || r > '9' {
				allDigit = false
			}
		}
		switch {
		case allLower:
			if len(p) >= 2 {
				words++
			}
		case allDigit && len(p) <= 4:
			numeric++
			if numeric > 1 {
				return false
			}
		default:
			return false
		}
	}
	return words >= 2
}

func redact(cmd string) string {
	return RedactCommand(cmd)
}
