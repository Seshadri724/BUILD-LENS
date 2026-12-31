// Command bl-agent scores a JSONL event stream into a run manifest + SARIF,
// and manages background recording with fail-open lifecycle hooks.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/buildlens/buildlens/pkg/agent"
	"github.com/buildlens/buildlens/pkg/correlate"
	"github.com/buildlens/buildlens/pkg/diff"
	"github.com/buildlens/buildlens/pkg/otel"
	"github.com/buildlens/buildlens/pkg/policy"
	"github.com/buildlens/buildlens/pkg/receipt"
	"github.com/buildlens/buildlens/pkg/runschema"
	"github.com/buildlens/buildlens/pkg/sarif"
)

// Version is overridden at release build time via -ldflags "-X main.Version=...".
var Version = "2.0.0-dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bl-agent <score|record|policy|version|diff|leastpriv|receipt|hunt|encrypt> [options]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "score":
		err = score(os.Args[2:])
	case "record":
		err = record(os.Args[2:])
	case "policy":
		err = policyCmd(os.Args[2:])
	case "version":
		err = versionCmd(os.Args[2:])
	case "diff":
		err = diffCmd(os.Args[2:])
	case "leastpriv":
		err = leastprivCmd(os.Args[2:])
	case "receipt":
		err = receiptCmd(os.Args[2:])
	case "hunt":
		err = huntCmd(os.Args[2:])
	case "encrypt":
		err = encryptCmd(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "bl-agent: unknown command %q — exiting 0 (fail-open)\n", os.Args[1])
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "bl-agent %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func appendDegradedReason(h *runschema.AgentHealth, reason string) {
	h.Degraded = true
	h.DegradedReasons = append(h.DegradedReasons, reason)
	if h.DegradedReason == "" {
		h.DegradedReason = reason
	} else {
		h.DegradedReason += "; " + reason
	}
}

func score(args []string) error {
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	in := fs.String("in", "", "JSONL events (spike or schema)")
	out := fs.String("out", "buildlens-manifest.json", "manifest JSON output")
	sarifPath := fs.String("sarif", "", "optional SARIF output path")
	digestOut := fs.String("digest-out", "", "optional behavior digest JSON output path")
	receiptOut := fs.String("receipt-out", "", "optional in-toto evidence receipt JSON output path")
	otlpEndpoint := fs.String("otlp-endpoint", "", "optional OTLP/HTTP trace endpoint (fail-open)")
	canaryPaths := fs.String("canary-paths", "", "comma-separated decoy canary paths")
	summaryDetail := fs.String("summary-detail", "", "step summary detail: minimal or verbose (default minimal on public repos)")
	expectHeartbeat := fs.Bool("expect-heartbeat", false, "mark degraded if agent stats lack heartbeat verification")
	lockfile := fs.String("lockfile", "package-lock.json", "path to package-lock.json for attribution")
	allowHosts := fs.String("allow-hosts", "", "comma-separated extra hosts install scripts may contact")
	statsPath := fs.String("stats", "", "optional path to agent stats JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var m runschema.Manifest
	if *in == "" {
		health := runschema.AgentHealth{}
		appendDegradedReason(&health, "event_file_missing: no input file provided")
		m = runschema.Manifest{
			SchemaVersion:  runschema.SchemaVersion,
			RulesetVersion: runschema.RulesetVersion,
			Status:         "degraded",
			AgentHealth:    health,
		}
	} else {
		events, err := correlate.LoadJSONLFile(*in)
		if err != nil {
			// A missing event file MUST NOT generate a clean manifest
			reason := fmt.Sprintf("event_file_error: %v", err)
			if errors.Is(err, os.ErrNotExist) {
				reason = "event_file_missing: file does not exist"
			}
			health := runschema.AgentHealth{}
			appendDegradedReason(&health, reason)
			m = runschema.Manifest{
				SchemaVersion:  runschema.SchemaVersion,
				RulesetVersion: runschema.RulesetVersion,
				Status:         "degraded",
				AgentHealth:    health,
			}
		} else {
			var health runschema.AgentHealth
			if *statsPath != "" {
				stBytes, err := os.ReadFile(*statsPath)
				if err != nil {
					appendDegradedReason(&health, fmt.Sprintf("stats_file_missing: %v", err))
				} else {
					var st agent.AgentStats
					if err := json.Unmarshal(stBytes, &st); err != nil {
						appendDegradedReason(&health, fmt.Sprintf("stats_file_invalid: %v", err))
					} else {
						health.EventsSeen = uint64(st.EventsTotal)
						health.EventsDropped = st.RingBufferDrops + st.EnforceRingBufferDrops
						health.HeartbeatVerified = st.HeartbeatVerified
						health.KernelVersion = st.KernelVersion
						health.Coverage = runschema.Coverage{
							ProbesAttached:  st.ProbesAttached,
							LSMBpf:          st.LSMBpf,
							RingbufBytes:    st.RingbufBytes,
							EventsDropped:   health.EventsDropped,
							MapOverflows:    st.MapOverflows,
							KnownBlindSpots: st.KnownBlindSpots,
						}
						if health.EventsDropped > 0 {
							appendDegradedReason(&health, fmt.Sprintf("ring_buffer_drop: %d probe event(s), %d audit event(s) dropped by kernel", st.RingBufferDrops, st.EnforceRingBufferDrops))
						}
						if *expectHeartbeat && !st.HeartbeatVerified {
							appendDegradedReason(&health, "heartbeat_missing: agent heartbeat was not verified")
						}
					}
				}
			} else if *expectHeartbeat {
				appendDegradedReason(&health, "heartbeat_missing: stats file not provided")
			}

			m = correlate.ScoreWithOptions(events, correlate.ScoreOptions{
				LockfilePath: *lockfile,
				AgentHealth:  health,
				AllowHosts:   parseAllowHosts(*allowHosts),
				CanaryPaths:  parseAllowHosts(*canaryPaths),
			})
		}
	}

	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if *digestOut != "" {
		digest := runschema.BehaviorDigest{
			SchemaVersion:  runschema.SchemaVersion,
			RulesetVersion: runschema.RulesetVersion,
		}
		if m.Digest != nil {
			digest = *m.Digest
		}
		if err := diff.WriteDigestFile(*digestOut, digest); err != nil {
			return err
		}
	}
	if *sarifPath != "" {
		if err := sarif.WriteFile(*sarifPath, m); err != nil {
			return err
		}
	}
	if *receiptOut != "" {
		r, err := receipt.Build(m, []string{*out}, receipt.Metadata{
			Repository:  os.Getenv("GITHUB_REPOSITORY"),
			CommitSHA:   os.Getenv("GITHUB_SHA"),
			RunID:       os.Getenv("GITHUB_RUN_ID"),
			GeneratedAt: time.Now().UTC(),
		})
		if err != nil {
			return err
		}
		if err := receipt.WriteFile(*receiptOut, r); err != nil {
			return err
		}
	}
	if *otlpEndpoint != "" {
		if err := otel.Export(context.Background(), m, otel.ExportOptions{
			Endpoint:    *otlpEndpoint,
			ServiceName: "buildlens",
		}); err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				fmt.Printf("::warning::BuildLens OTLP export failed (fail-open): %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "BuildLens OTLP export warning (fail-open): %v\n", err)
			}
		}
	}

	publicRepo := strings.EqualFold(os.Getenv("BUILDLENS_PUBLIC_REPO"), "true")
	detail := *summaryDetail
	if detail == "" || strings.EqualFold(detail, "auto") {
		if publicRepo {
			detail = "minimal"
		} else {
			detail = "verbose"
		}
	}
	minimal := strings.EqualFold(detail, "minimal")

	// Write to GITHUB_STEP_SUMMARY if available
	if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" {
		summaryMd := sarif.GenerateStepSummaryWithOptions(m, sarif.SummaryOptions{
			Detail:     detail,
			PublicRepo: publicRepo,
		})
		if f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.WriteString(summaryMd)
			f.Close()
		}
	}

	// Print concise summary
	printSummary(m, minimal)
	return nil
}

func printSummary(m runschema.Manifest, minimal bool) {
	if m.Status == "degraded" {
		reason := m.AgentHealth.DegradedReason
		if reason == "" && len(m.AgentHealth.DegradedReasons) > 0 {
			reason = strings.Join(m.AgentHealth.DegradedReasons, "; ")
		}
		fmt.Printf("BuildLens — degraded (reason: %s)\n", reason)
		return
	}

	fmt.Printf("BuildLens — %s, %d findings, %d unique dest hosts (ruleset %s)\n",
		m.Status, len(m.Findings), uniqueDests(m), m.RulesetVersion)

	for _, f := range m.Findings {
		pkgName := f.Aggregatable.Package.Name
		if pkgName == "" {
			pkgName = "unknown"
		}
		bytesSent := "not measured"
		if f.Aggregatable.BytesSent != nil {
			bytesSent = fmt.Sprint(*f.Aggregatable.BytesSent)
		}
		dest := f.Aggregatable.DestHost
		if dest == "" {
			dest = "none"
		}
		var line string
		if minimal {
			tier := f.Aggregatable.FileTier
			if tier == "" {
				tier = "unknown"
			}
			line = fmt.Sprintf("[%s] %s | pkg: %s | tier: %s | dest: %s | TCP bytes counted: %s",
				f.Severity, f.Rule, pkgName, tier, dest, bytesSent)
		} else {
			scrubbedChain := make([]string, len(f.Context.ProcessChain))
			for i, c := range f.Context.ProcessChain {
				scrubbedChain[i] = correlate.RedactCommand(c)
			}
			chain := strings.Join(scrubbedChain, " → ")
			if chain == "" {
				chain = correlate.RedactCommand(f.Context.Comm)
			}
			pathPart := ""
			if f.Context.Path != "" {
				pathPart = fmt.Sprintf(" | path opened: %s", correlate.RedactCommand(f.Context.Path))
			}
			line = fmt.Sprintf("[%s] %s | pkg: %s%s | dest: %s | TCP bytes counted: %s | chain: %s",
				f.Severity, f.Rule, pkgName, pathPart, dest, bytesSent, chain)
			if f.Context.Agent != "" {
				line += " | via AI agent: " + correlate.RedactCommand(f.Context.Agent)
			}
		}
		// On Actions, the annotation line replaces the plain one: it still prints in
		// the log, and also shows on the run page and PR checks.
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			annotation := "notice"
			switch f.Severity {
			case "critical":
				annotation = "error"
			case "high":
				annotation = "warning"
			}
			fmt.Printf("::%s title=BuildLens %s::%s\n", annotation, f.Rule,
				strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(line))
		} else {
			fmt.Println("  • " + line)
		}
	}
	if !minimal {
		for _, a := range m.Agents {
			fmt.Printf("AI agent %s: %d commands, secret files: %s, hosts: %s\n",
				a.Agent, len(a.Commands)+a.CommandsOmitted, orNone(a.SecretFiles), orNone(a.Hosts))
		}
	}
}

// parseAllowHosts splits a comma-separated host list, dropping empties.
// Matching itself is case-insensitive in the correlator.
func parseAllowHosts(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// policyCmd aggregates event and/or observation ledger inputs into an
// observed-egress policy (YAML, reviewable) or an audit ledger fragment
// (JSONL, appendable). Aggregates only — safe to commit.
func policyCmd(args []string) error {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	in := fs.String("in", "", "comma-separated event JSONL and/or observation JSONL inputs")
	out := fs.String("out", ".buildlens/policy.yml", "policy output path (\"-\" for stdout)")
	format := fs.String("format", "yaml", "output format: yaml (reviewable policy) or jsonl (ledger fragment)")
	lockfile := fs.String("lockfile", "package-lock.json", "path to package-lock.json for attribution")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "yaml" && *format != "jsonl" {
		return fmt.Errorf("unknown format %q: want yaml or jsonl", *format)
	}
	inputs := parseAllowHosts(*in)
	if len(inputs) == 0 {
		return fmt.Errorf("no inputs: pass -in run1.jsonl[,run2.jsonl...]")
	}
	recs, st, err := policy.SummarizeFiles(inputs, *lockfile)
	if err != nil {
		return err
	}
	var data []byte
	if *format == "jsonl" {
		data, err = policy.MarshalJSONL(recs)
	} else {
		data, err = policy.MarshalYAMLPolicy(recs, st)
	}
	if err != nil {
		return err
	}
	if err := policy.WriteFile(*out, data); err != nil {
		return err
	}
	hosts := map[string]struct{}{}
	for _, r := range recs {
		hosts[r.Host] = struct{}{}
	}
	fmt.Printf("BuildLens policy — %d hosts, %d package entries from %d runs (%d events) → %s\n",
		len(hosts), len(recs), st.Runs, st.Events, *out)
	return nil
}

func orNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func uniqueDests(m runschema.Manifest) int {
	seen := map[string]struct{}{}
	for _, f := range m.Findings {
		if f.Aggregatable.DestHost != "" {
			seen[f.Aggregatable.DestHost] = struct{}{}
		}
	}
	return len(seen)
}
