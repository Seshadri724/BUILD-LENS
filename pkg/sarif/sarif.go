package sarif

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/buildlens/buildlens/pkg/correlate"
	"github.com/buildlens/buildlens/pkg/runschema"
	"github.com/buildlens/buildlens/pkg/triage"
)

var defaultKnownBlindSpots = []string{
	"io_uring_unmonitored",
	"udp_egress_unmonitored",
	"in_memory_env_reads_without_file_open",
	"ipc_cross_process_taint",
}

// SummaryOptions controls how GenerateStepSummaryWithOptions renders markdown
// for GITHUB_STEP_SUMMARY.
type SummaryOptions struct {
	// Detail is "minimal", "verbose", or "auto" (empty defaults to verbose
	// unless PublicRepo is true).
	Detail      string
	LeastPrivMD string
	DiffMD      string
	PublicRepo  bool
}

type logFile struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool     `json:"tool"`
	Results []result `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri"`
	Version        string `json:"version"`
	Rules          []rule `json:"rules"`
}

type rule struct {
	ID               string `json:"id"`
	ShortDescription text   `json:"shortDescription"`
	HelpURI          string `json:"helpUri,omitempty"`
}

type text struct {
	Text string `json:"text"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine int `json:"startLine"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             text              `json:"message"`
	Locations           []location        `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

func FromManifest(m runschema.Manifest) logFile {
	results := make([]result, 0, len(m.Findings))
	for _, f := range m.Findings {
		pkg := f.Aggregatable.Package
		pkgDisplay := pkg.Name
		if pkg.Version != "" {
			pkgDisplay = fmt.Sprintf("%s@%s", pkg.Name, pkg.Version)
		}
		if pkgDisplay == "" {
			pkgDisplay = "unknown"
		}

		sf := scrubFinding(f)
		chain := strings.Join(sf.Context.ProcessChain, " → ")
		if chain == "" {
			chain = sf.Context.Comm
		}

		lifecycle := sf.Context.Attribution.Lifecycle
		if lifecycle == "" {
			lifecycle = "unknown"
		}
		confidence := sf.Context.Attribution.Confidence
		if confidence == "" {
			confidence = "unknown"
		}

		var msgParts []string
		msgParts = append(msgParts, headline(sf), "")
		if sf.Context.Agent != "" {
			msgParts = append(msgParts, "AI agent: "+sf.Context.Agent)
		}
		if sf.Context.StepName != "" {
			msgParts = append(msgParts, "Step: "+sf.Context.StepName)
		}
		if sf.Context.Canary {
			msgParts = append(msgParts, "Canary decoy: true")
		}
		msgParts = append(msgParts,
			"Package: "+pkgDisplay,
			"Lifecycle: "+lifecycle,
		)
		if sf.Context.Path != "" {
			msgParts = append(msgParts, "Sensitive path opened: "+sf.Context.Path)
		}
		msgParts = append(msgParts,
			"Process chain: "+chain,
			"Destination: "+destDisplay(sf),
			"TCP bytes accepted for process/destination over run: "+bytesSent(sf),
		)
		if sf.Context.Path != "" {
			msgParts = append(msgParts, fmt.Sprintf("Time from open to connection: %d ms", sf.Aggregatable.ElapsedMS))
		}
		msgParts = append(msgParts,
			"Confidence: "+confidence,
			"",
			"Recommended action:",
			advice(sf),
			"",
			triage.Render(sf),
		)
		msg := strings.Join(msgParts, "\n")

		fp := f.Context.Fingerprint
		if fp == "" {
			fp = fmt.Sprintf("%s|%s|%s|%s", f.Rule, f.Aggregatable.FileTier, f.Aggregatable.DestHost, pkg.Name)
		}

		locs := []location{
			{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: "package.json"},
					Region:           &region{StartLine: 1},
				},
			},
		}

		results = append(results, result{
			RuleID:    f.Rule,
			Level:     level(f),
			Message:   text{Text: msg},
			Locations: locs,
			PartialFingerprints: map[string]string{
				"buildlens/v1": fp,
			},
		})
	}

	return logFile{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []run{{
			Tool: tool{Driver: driver{
				Name:           "BuildLens",
				InformationURI: "https://github.com/buildlens/buildlens",
				Version:        m.RulesetVersion,
				Rules: []rule{{
					ID:               "TAINTED_EGRESS",
					ShortDescription: text{Text: "Successful sensitive-path open followed by an outbound TCP connection (correlated evidence)"},
					HelpURI:          "https://github.com/buildlens/buildlens/blob/main/docs/rules/TAINTED_EGRESS.md",
				}, {
					ID:               "PROCESS_MEMORY_READ",
					ShortDescription: text{Text: "Process successfully opened another process's memory or environment path"},
				}, {
					ID:               "INSTALL_SCRIPT_EGRESS",
					ShortDescription: text{Text: "Dependency install script contacted a host other than the package registry"},
				}, {
					ID:               "ENV_EXFIL",
					ShortDescription: text{Text: "Install script holding secret-named environment variables contacted an unexpected host"},
				}, {
					ID:               "CANARY_TRIGGERED",
					ShortDescription: text{Text: "Process accessed a configured BuildLens decoy canary file"},
				}, {
					ID:               "ALLOWLISTED_HOST_EXFIL",
					ShortDescription: text{Text: "Credential-tainted process or install script contacted an allowlisted/shared exfil-capable host"},
				}},
			}},
			Results: results,
		}},
	}
}

// GenerateStepSummary produces verbose markdown formatted for GITHUB_STEP_SUMMARY.
func GenerateStepSummary(m runschema.Manifest) string {
	return GenerateStepSummaryWithOptions(m, SummaryOptions{Detail: "verbose"})
}

// GenerateStepSummaryWithOptions produces markdown formatted for GITHUB_STEP_SUMMARY,
// honoring minimal/public-repo redaction and always rendering coverage limits.
func GenerateStepSummaryWithOptions(m runschema.Manifest, opts SummaryOptions) string {
	minimal := isMinimalMode(opts)
	var sb strings.Builder

	if m.Status == "degraded" {
		sb.WriteString("### ⚠️ BuildLens Runtime: DEGRADED\n\n")
		reasons := m.AgentHealth.DegradedReasons
		if len(reasons) == 0 && m.AgentHealth.DegradedReason != "" {
			reasons = []string{m.AgentHealth.DegradedReason}
		}
		if len(reasons) > 0 {
			sb.WriteString(fmt.Sprintf("**Reason:** `%s`\n\n", strings.Join(scrubSlice(reasons), "; ")))
		}
		sb.WriteString(fmt.Sprintf("**Events observed:** %d · **Events dropped:** %d\n\n", m.AgentHealth.EventsSeen, m.AgentHealth.EventsDropped))
		sb.WriteString("> BuildLens operated in fail-open mode. Builds were not interrupted, but complete runtime observation was unavailable.\n\n")
		sb.WriteString(coverageSection(m))
		appendOptionalSections(&sb, opts)
		return sb.String()
	}

	if len(m.Findings) == 0 {
		sb.WriteString("### ✅ BuildLens Runtime: NO FINDINGS\n\n")
		sb.WriteString("No configured findings were produced from the events BuildLens captured. This is not proof that the build had no suspicious activity.\n\n")
		sb.WriteString(fmt.Sprintf("**Events observed:** %d · **Events dropped:** %d\n\n", m.AgentHealth.EventsSeen, m.AgentHealth.EventsDropped))
		sb.WriteString(coverageSection(m))
		sb.WriteString(agentSection(m, minimal))
		appendOptionalSections(&sb, opts)
		return sb.String()
	}

	sb.WriteString(fmt.Sprintf("### 🚨 BuildLens Alert: %d Security Finding(s)\n\n", len(m.Findings)))

	for i, f := range m.Findings {
		pkg := f.Aggregatable.Package
		pkgDisplay := pkg.Name
		if pkg.Version != "" {
			pkgDisplay = fmt.Sprintf("%s@%s", pkg.Name, pkg.Version)
		}
		if pkgDisplay == "" {
			pkgDisplay = "unknown"
		}

		sb.WriteString(fmt.Sprintf("#### Finding %d: %s\n\n", i+1, f.Rule))
		sb.WriteString(fmt.Sprintf("- **Severity:** `%s`\n", f.Severity))
		sb.WriteString(fmt.Sprintf("- **Package:** `%s`\n", pkgDisplay))
		if f.Aggregatable.FileTier != "" {
			sb.WriteString(fmt.Sprintf("- **File Tier:** `%s`\n", f.Aggregatable.FileTier))
		}
		sb.WriteString(fmt.Sprintf("- **Destination:** `%s`\n", destDisplay(f)))
		sb.WriteString(fmt.Sprintf("- **TCP Bytes Accepted for Process/Destination (run total):** `%s`\n", bytesSent(f)))

		if minimal {
			if f.Context.StepName != "" {
				sb.WriteString(fmt.Sprintf("- **Step:** `%s`\n", scrubContext(f.Context.StepName)))
			}
			if f.Context.Canary {
				sb.WriteString("- **Canary:** `true`\n")
			}
			sb.WriteString("\n")
			sb.WriteString("> Detailed command lines, process chains, and workspace paths are omitted in minimal/public summary mode.\n\n")
			sb.WriteString("---\n\n")
			continue
		}

		sf := scrubFinding(f)
		chain := strings.Join(sf.Context.ProcessChain, " → ")
		if chain == "" {
			chain = sf.Context.Comm
		}
		lifecycle := sf.Context.Attribution.Lifecycle
		confidence := sf.Context.Attribution.Confidence
		if confidence == "" {
			confidence = "unknown"
		}
		if lifecycle != "" {
			sb.WriteString(fmt.Sprintf("- **Lifecycle:** `%s`\n", lifecycle))
		}
		if sf.Context.Path != "" {
			sb.WriteString(fmt.Sprintf("- **Sensitive Path Opened:** `%s` (%s; successful `openat`)\n", sf.Context.Path, sf.Aggregatable.FileTier))
		}
		sb.WriteString(fmt.Sprintf("- **Process Chain:** `%s`\n", chain))
		if sf.Context.Cmdline != "" {
			sb.WriteString(fmt.Sprintf("- **Command:** `%s`\n", sf.Context.Cmdline))
		}
		if sf.Context.Path != "" {
			sb.WriteString(fmt.Sprintf("- **Time from Open to Connection:** `%d ms`\n", sf.Aggregatable.ElapsedMS))
		}
		sb.WriteString(fmt.Sprintf("- **Package Attribution Confidence:** `%s`\n", confidence))
		if sf.Context.StepName != "" {
			sb.WriteString(fmt.Sprintf("- **Step:** `%s`\n", sf.Context.StepName))
		}
		if sf.Context.ToolCallID != "" {
			sb.WriteString(fmt.Sprintf("- **Tool Call ID:** `%s`\n", sf.Context.ToolCallID))
		}
		if sf.Context.Canary {
			sb.WriteString("- **Canary:** `true`\n")
		}
		if sf.Context.Agent != "" {
			sb.WriteString(fmt.Sprintf("- **Via AI agent:** `%s`\n", sf.Context.Agent))
		}
		if len(sf.Context.EnvVars) > 0 {
			sb.WriteString(fmt.Sprintf("- **Env vars held:** `%s`\n", strings.Join(sf.Context.EnvVars, "`, `")))
		}
		sb.WriteString("\n**Recommended Action:**\n")
		if pkg.Ecosystem == "agent" {
			sb.WriteString(triage.PromptInjectionAdvice + "\n\n")
		} else if pkg.IsUnknown() {
			sb.WriteString("Identify the responsible dependency or step from the process chain above, then remove or pin it.\n\n")
		} else if f.Rule == "INSTALL_SCRIPT_EGRESS" && f.Aggregatable.DestHost != "" {
			sb.WriteString(fmt.Sprintf("Verify `%s` belongs to `%s`. If it is an expected binary mirror, add it via `allow-hosts: %q`; otherwise remove the dependency:\n\n```bash\nnpm uninstall %s && npm install --package-lock-only\n```\n\n", f.Aggregatable.DestHost, pkg.Name, f.Aggregatable.DestHost, pkg.Name))
		} else {
			sb.WriteString("```bash\nnpm uninstall " + pkg.Name + " && npm install --package-lock-only\n```\n\n")
		}
		sb.WriteString("<details><summary>Suggested context (auto-generated)</summary>\n\n")
		sb.WriteString(triage.Render(sf))
		sb.WriteString("\n</details>\n\n")
		sb.WriteString("---\n\n")
	}

	sb.WriteString(coverageSection(m))
	sb.WriteString(agentSection(m, minimal))
	appendOptionalSections(&sb, opts)
	return sb.String()
}

func isMinimalMode(opts SummaryOptions) bool {
	if strings.EqualFold(opts.Detail, "minimal") {
		return true
	}
	if opts.PublicRepo && !strings.EqualFold(opts.Detail, "verbose") {
		return true
	}
	return false
}

func coverageSection(m runschema.Manifest) string {
	var sb strings.Builder
	sb.WriteString("#### Coverage & Known Blind Spots\n\n")
	cov := m.AgentHealth.Coverage
	if len(cov.ProbesAttached) > 0 {
		sb.WriteString(fmt.Sprintf("- **Probes attached:** %s\n", codeList(cov.ProbesAttached)))
	}
	sb.WriteString(fmt.Sprintf("- **LSM BPF:** `%t`\n", cov.LSMBpf))
	if cov.RingbufBytes > 0 {
		sb.WriteString(fmt.Sprintf("- **Ring buffer:** `%d bytes`\n", cov.RingbufBytes))
	}
	if m.AgentHealth.KernelVersion != "" {
		sb.WriteString(fmt.Sprintf("- **Kernel:** `%s`\n", m.AgentHealth.KernelVersion))
	}
	sb.WriteString(fmt.Sprintf("- **Heartbeat verified:** `%t`\n", m.AgentHealth.HeartbeatVerified))
	sb.WriteString(fmt.Sprintf("- **Events dropped:** %d\n", m.AgentHealth.EventsDropped))

	blindSpots := cov.KnownBlindSpots
	if len(blindSpots) == 0 {
		blindSpots = defaultKnownBlindSpots
	}
	sb.WriteString(fmt.Sprintf("- **Known blind spots:** %s\n\n", codeList(blindSpots)))
	return sb.String()
}

func appendOptionalSections(sb *strings.Builder, opts SummaryOptions) {
	if diffMD := strings.TrimSpace(opts.DiffMD); diffMD != "" {
		sb.WriteString(diffMD)
		sb.WriteString("\n\n")
	}
	if lpMD := strings.TrimSpace(opts.LeastPrivMD); lpMD != "" {
		sb.WriteString(lpMD)
		sb.WriteString("\n\n")
	}
}

// agentSection lists what each AI coding agent did, even on a clean run: what
// it ran, which secrets it opened and where it connected. In minimal mode,
// commands and secret file paths are omitted.
func agentSection(m runschema.Manifest, minimal bool) string {
	var sb strings.Builder
	for _, a := range m.Agents {
		sb.WriteString(fmt.Sprintf("### 🤖 AI agent activity: `%s`\n\n", scrubContext(a.Agent)))
		if minimal {
			sb.WriteString(fmt.Sprintf("- **Secret file opens:** %d\n", len(a.SecretFiles)))
			sb.WriteString(fmt.Sprintf("- **Hosts contacted:** %s\n", codeList(a.Hosts)))
			sb.WriteString(fmt.Sprintf("- **Commands run:** %d\n\n", len(a.Commands)+a.CommandsOmitted))
			continue
		}
		sb.WriteString(fmt.Sprintf("- **Secret files opened:** %s\n", codeList(scrubSlice(a.SecretFiles))))
		sb.WriteString(fmt.Sprintf("- **Hosts contacted:** %s\n", codeList(a.Hosts)))
		sb.WriteString(fmt.Sprintf("- **Commands run:** %d\n\n", len(a.Commands)+a.CommandsOmitted))
		if len(a.Commands) > 0 {
			sb.WriteString("<details><summary>Commands (secret-looking strings masked)</summary>\n\n```text\n")
			for _, c := range a.Commands {
				safe := scrubContext(c)
				// A command containing ``` would close the block early.
				sb.WriteString(strings.ReplaceAll(safe, "```", "'''") + "\n")
			}
			if a.CommandsOmitted > 0 {
				sb.WriteString(fmt.Sprintf("… and %d more\n", a.CommandsOmitted))
			}
			sb.WriteString("```\n\n</details>\n\n")
		}
	}
	return sb.String()
}

func scrubFinding(f runschema.Finding) runschema.Finding {
	f.Context.Path = scrubContext(f.Context.Path)
	f.Context.Cwd = scrubContext(f.Context.Cwd)
	f.Context.Cmdline = scrubContext(f.Context.Cmdline)
	f.Context.ExePath = scrubContext(f.Context.ExePath)
	f.Context.Agent = scrubContext(f.Context.Agent)
	f.Context.StepName = scrubContext(f.Context.StepName)
	f.Context.ToolCallID = scrubContext(f.Context.ToolCallID)
	f.Context.ProcessChain = scrubSlice(f.Context.ProcessChain)
	return f
}

func scrubContext(s string) string {
	if s == "" {
		return s
	}
	return correlate.RedactCommand(s)
}

func scrubSlice(items []string) []string {
	if len(items) == 0 {
		return items
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = scrubContext(item)
	}
	return out
}

func advice(f runschema.Finding) string {
	if f.Aggregatable.Package.Ecosystem == "agent" {
		return strings.ReplaceAll(triage.PromptInjectionAdvice, "`", "")
	}
	if f.Aggregatable.Package.IsUnknown() {
		return "Identify the responsible dependency or step from the process chain, then remove or pin it."
	}
	if f.Rule == "INSTALL_SCRIPT_EGRESS" {
		if h := f.Aggregatable.DestHost; h != "" {
			return fmt.Sprintf("Verify %s belongs to the dependency; if expected, add it via allow-hosts (%s), otherwise remove the dependency.", h, h)
		}
		return "Verify this outbound call belongs to the dependency; otherwise remove it and regenerate the lockfile."
	}
	return "Remove the dependency and regenerate package-lock.json."
}

func codeList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return "`" + strings.Join(items, "`, `") + "`"
}

func headline(f runschema.Finding) string {
	switch f.Rule {
	case "PROCESS_MEMORY_READ":
		return "Critical: process opened another process's memory or environment path"
	case "INSTALL_SCRIPT_EGRESS":
		return "Medium: dependency install script contacted an unexpected host"
	case "ENV_EXFIL":
		return "High: install script holding secrets contacted an unexpected host"
	case "CANARY_TRIGGERED":
		return "Critical: decoy canary credential file accessed"
	case "ALLOWLISTED_HOST_EXFIL":
		return "Critical: credential-tainted process contacted an allowlisted/shared host"
	}
	return "Critical: dependency credential access"
}

func level(f runschema.Finding) string {
	switch f.Severity {
	case "critical":
		return "error"
	case "high":
		return "warning"
	default:
		return "note"
	}
}

func fileDisplay(f runschema.Finding) string {
	if f.Context.Path == "" {
		return "none"
	}
	return f.Context.Path
}

func destDisplay(f runschema.Finding) string {
	if f.Aggregatable.DestHost == "" {
		return "none"
	}
	return f.Aggregatable.DestHost
}

func bytesSent(f runschema.Finding) string {
	if f.Aggregatable.BytesSent == nil {
		return "not measured"
	}
	return fmt.Sprint(*f.Aggregatable.BytesSent)
}

func WriteFile(path string, m runschema.Manifest) error {
	b, err := json.MarshalIndent(FromManifest(m), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
