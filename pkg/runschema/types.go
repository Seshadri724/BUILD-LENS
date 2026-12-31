// Package runschema is the replay-ready run ledger (ROADMAP M1.8).
// Aggregatable fields are a separate struct from repo-identifying context
// so fleet rollups cannot accidentally join on paths or repo names.
package runschema

const (
	SchemaVersion  = "2"
	RulesetVersion = "2.0.0"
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
	// StartNS is the monotonic boot-time task start timestamp (ns) used with
	// PID to prevent PID-reuse aliasing. Zero on legacy v1 recordings.
	StartNS uint64 `json:"start_ns,omitempty"`
	// ExePath/ExeInode/ExeDev capture resolved executable identity at exec so
	// exemptions never trust spoofable process comm names alone.
	ExePath  string `json:"exe_path,omitempty"`
	ExeInode uint64 `json:"exe_inode,omitempty"`
	ExeDev   uint64 `json:"exe_dev,omitempty"`
	// StepName records the CI step boundary active when the event occurred.
	StepName string `json:"step_name,omitempty"`
	// ToolCallID links an exec event back to an AI agent's tool invocation
	// span (from BUILDLENS_TOOL_CALL_ID) for intent-to-syscall correlation.
	ToolCallID string `json:"tool_call_id,omitempty"`
	// Canary marks an event that touched an explicitly configured decoy path or token.
	Canary bool `json:"canary,omitempty"`
}

// Coverage discloses exactly what the agent monitored and what stayed blind.
// Receipts and summaries must report these limits rather than claiming total coverage.
type Coverage struct {
	ProbesAttached  []string          `json:"probes_attached,omitempty"`
	LSMBpf          bool              `json:"lsm_bpf"`
	RingbufBytes    uint64            `json:"ringbuf_bytes,omitempty"`
	EventsDropped   uint64            `json:"events_dropped"`
	MapOverflows    map[string]uint64 `json:"map_overflows,omitempty"`
	KnownBlindSpots []string          `json:"known_blind_spots,omitempty"`
}

// AgentHealth reports telemetry, event drops, and degradation status.
type AgentHealth struct {
	Degraded          bool     `json:"degraded"`
	DegradedReason    string   `json:"degraded_reason,omitempty"`
	DegradedReasons   []string `json:"degraded_reasons,omitempty"`
	HeartbeatVerified bool     `json:"heartbeat_verified,omitempty"`
	EventsSeen        uint64   `json:"events_seen"`
	EventsDropped     uint64   `json:"events_dropped"`
	KernelVersion     string   `json:"kernel_version,omitempty"`
	Coverage          Coverage `json:"coverage,omitempty"`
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
	// StartNS disambiguates PID reuse in forensic output.
	StartNS uint64 `json:"start_ns,omitempty"`
	// ExePath records the resolved executable path (unspoofable vs comm).
	ExePath string `json:"exe_path,omitempty"`
	// StepName names the CI step active during the observation.
	StepName string `json:"step_name,omitempty"`
	// ToolCallID links the finding to an AI agent's OTel tool invocation span.
	ToolCallID string `json:"tool_call_id,omitempty"`
	// Canary reports whether a zero-FP decoy credential was accessed.
	Canary bool `json:"canary,omitempty"`
}

type Finding struct {
	Rule         string         `json:"rule"`
	Severity     string         `json:"severity"`
	Aggregatable FindingAgg     `json:"aggregatable"`
	Context      FindingContext `json:"context"`
}

// BehaviorEntry is a strictly aggregatable summary of observed package or step
// behavior (including clean runs). It must NEVER hold paths, repo names, SHAs,
// usernames, or command lines so it is safe to cache and diff across branches.
type BehaviorEntry struct {
	Package         PackageID `json:"package"`
	Lifecycle       string    `json:"lifecycle,omitempty"`
	FileTiers       []string  `json:"file_tiers,omitempty"`
	DestHosts       []string  `json:"dest_hosts,omitempty"`
	ByteBucket      string    `json:"byte_bucket,omitempty"`
	SubprocessComms []string  `json:"subprocess_comms,omitempty"`
	Connects        int       `json:"connects"`
}

// BehaviorDigest captures the normalized runtime behavior envelope of a run
// for base-vs-PR dependency diffing with zero repo-identifying context.
type BehaviorDigest struct {
	SchemaVersion  string          `json:"schema_version"`
	RulesetVersion string          `json:"ruleset_version"`
	Entries        []BehaviorEntry `json:"entries"`
}

// StepEnvSnapshot records sensitive environment variable NAMES (never values)
// inherited by processes in a CI step alongside observed network/file activity.
// Local/repo context — used to generate secret least-privilege YAML diffs.
type StepEnvSnapshot struct {
	StepName       string   `json:"step_name"`
	EnvNames       []string `json:"env_names,omitempty"`
	HostsContacted []string `json:"hosts_contacted,omitempty"`
	SensitiveTiers []string `json:"sensitive_tiers,omitempty"`
	PackageScripts []string `json:"package_scripts,omitempty"`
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
	// Digest holds the strictly aggregatable behavior envelope for base-vs-PR diffing.
	Digest *BehaviorDigest `json:"digest,omitempty"`
	// StepEnvs tracks env var names inherited per CI step (never values).
	StepEnvs []StepEnvSnapshot `json:"step_envs,omitempty"`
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
