// Package runschema is the replay-ready run ledger (ROADMAP M1.8).
// Aggregatable fields are a separate struct from repo-identifying context
// so fleet rollups cannot accidentally join on paths or repo names.
package runschema

const (
	SchemaVersion  = "1"
	RulesetVersion = "1.3.0"
)

// PackageID is the only key used for cross-run aggregation.
type PackageID struct {
	Ecosystem     string `json:"ecosystem"`
	Name          string `json:"name"`
	Version       string `json:"version,omitempty"`
	IntegrityHash string `json:"integrity_hash,omitempty"`
}

func (p PackageID) IsUnknown() bool {
	return p.Name == "" || p.Name == "unknown"
}

func UnknownPackage() PackageID {
	return PackageID{Name: "unknown"}
}

// Attribution captures the runtime observation evidence of a package.
type Attribution struct {
	Package    PackageID `json:"package"`
	Confidence string    `json:"confidence,omitempty"` // confirmed | probable | unknown
	Lifecycle  string    `json:"lifecycle,omitempty"`  // preinstall | install | postinstall | build | test | runtime | unknown
}

func (a Attribution) IsUnknown() bool {
	return a.Package.IsUnknown()
}

func UnknownAttribution() Attribution {
	return Attribution{
		Package:    UnknownPackage(),
		Confidence: "unknown",
		Lifecycle:  "unknown",
	}
}

// Event is one kernel observation. TS is the event timestamp (unix nano),
// never wall clock at score time.
type Event struct {
	Kind string `json:"kind"`
	TS   int64  `json:"ts"`
	PID  uint32 `json:"pid"`
	PPID uint32 `json:"ppid"`
	Comm string `json:"comm"`
	Path string `json:"path,omitempty"`
	Dest string `json:"dest,omitempty"`
	// TCP ports identify a connection when correlating packet-level SNI with
	// process-level connect events. They are unset for non-TCP observations.
	Source     string `json:"source,omitempty"`
	SourcePort uint16 `json:"source_port,omitempty"`
	DestPort   uint16 `json:"dest_port,omitempty"`
	// Host is set on "dns" events: the name that resolved to Dest (an IP, no port).
	Host    string `json:"host,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
	// BytesSent is set on "send" events: total bytes the kernel accepted from
	// PID for Dest over the whole run (tcp_sendmsg return values).
	BytesSent uint64 `json:"bytes_sent,omitempty"`
	// EnvNames on "exec" events: sensitive-looking environment variable NAMES
	// present at exec (matched at capture; values are never read or stored).
	EnvNames []string `json:"env_names,omitempty"`
}

// AgentHealth reports telemetry, event drops, and degradation status.
type AgentHealth struct {
	Degraded       bool   `json:"degraded"`
	DegradedReason string `json:"degraded_reason,omitempty"`
	EventsSeen     uint64 `json:"events_seen"`
	EventsDropped  uint64 `json:"events_dropped"`
	KernelVersion  string `json:"kernel_version,omitempty"`
}

// FindingAgg is safe to roll up across customers.
type FindingAgg struct {
	Package   PackageID `json:"package"`
	DestHost  string    `json:"dest_host"`
	FileTier  string    `json:"file_tier"`
	ElapsedMS int64     `json:"elapsed_ms"`
	// BytesSent is nil when the run has no send telemetry (probe not attached
	// or old recording), so "not measured" is never reported as 0.
	BytesSent *uint64 `json:"bytes_sent,omitempty"`
}

// FindingContext is repo-identifying. Must not enter aggregate pipelines.
type FindingContext struct {
	PID          uint32      `json:"pid"`
	Comm         string      `json:"comm"`
	Path         string      `json:"path"`
	Dest         string      `json:"dest"`
	ProcessChain []string    `json:"process_chain,omitempty"`
	Cmdline      string      `json:"cmdline,omitempty"`
	Cwd          string      `json:"cwd,omitempty"`
	Fingerprint  string      `json:"fingerprint,omitempty"`
	Attribution  Attribution `json:"attribution,omitempty"`
	// EnvVars names the sensitive environment variables held at exec time.
	EnvVars []string `json:"env_vars,omitempty"`
	// Agent names the AI coding agent whose process tree did this, if any.
	Agent string `json:"agent,omitempty"`
}

type Finding struct {
	Rule         string         `json:"rule"`
	Severity     string         `json:"severity"`
	Aggregatable FindingAgg     `json:"aggregatable"`
	Context      FindingContext `json:"context"`
}

type Manifest struct {
	SchemaVersion  string      `json:"schema_version"`
	RulesetVersion string      `json:"ruleset_version"`
	Status         string      `json:"status"` // clean | findings | degraded
	EventCount     int         `json:"event_count"`
	AgentHealth    AgentHealth `json:"agent_health"`
	Findings       []Finding   `json:"findings"`
	// Agents reports what each AI coding agent's process tree did, findings or not.
	Agents []AgentActivity `json:"agents,omitempty"`
}

// AgentActivity is repo-identifying (commands and paths). Must not enter
// aggregate pipelines.
type AgentActivity struct {
	Agent           string   `json:"agent"`
	Commands        []string `json:"commands"` // in order run, secret-looking strings masked
	CommandsOmitted int      `json:"commands_omitted,omitempty"`
	SecretFiles     []string `json:"secret_files"`
	Hosts           []string `json:"hosts"`
}
