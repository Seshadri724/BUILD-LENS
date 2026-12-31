package agent

import (
	"io"
	"os"
	stdpath "path"
	"strconv"
	"strings"
	"time"
)

// RingbufSizeBytes is the ring buffer size configured in bpf/probes.bpf.c.
const RingbufSizeBytes uint64 = 8 * 1024 * 1024

// RecordOptions controls agent event capture and output behavior.
type RecordOptions struct {
	OutPath  string
	Duration time.Duration
	Debug    bool
	StatsOut string
	Probes   string // "all", "exec", "open", "connect", "send", "dns" ("dns" = hostname resolution: UDP DNS + TLS SNI)
	NoJSON   bool
	// Enforce "audit" attaches the cgroup egress hook, which records
	// would-block observations but always allows (deny verdicts are Phase 2).
	// Anything else (including "off") records observe-only.
	Enforce        string
	CanaryPaths    []string
	StepMarkerPath string
	HeartbeatPath  string
	Version        string
}

// AgentStats tracks runtime telemetry and event counters.
type AgentStats struct {
	RuntimeMS              int64             `json:"runtime_ms"`
	EventsTotal            int               `json:"events_total"`
	RingBufferDrops        uint64            `json:"ring_buffer_drops"`
	EnforceRingBufferDrops uint64            `json:"enforce_ring_buffer_drops"`
	FileSize               int64             `json:"file_size_bytes"`
	Counts                 map[string]int    `json:"counts"`
	AgentCPUTimeMS         int64             `json:"agent_cpu_time_ms"`
	RingbufBytes           uint64            `json:"ringbuf_bytes,omitempty"`
	MapOverflows           map[string]uint64 `json:"map_overflows,omitempty"`
	ProbesAttached         []string          `json:"probes_attached,omitempty"`
	LSMBpf                 bool              `json:"lsm_bpf"`
	KnownBlindSpots        []string          `json:"known_blind_spots,omitempty"`
	KernelVersion          string            `json:"kernel_version,omitempty"`
	HeartbeatVerified      bool              `json:"heartbeat_verified,omitempty"`
}

// DefaultKnownBlindSpots returns the architectural coverage gaps that the agent
// always discloses honestly regardless of which probes attached.
func DefaultKnownBlindSpots() []string {
	return []string{
		"io_uring_unmonitored",
		"udp_egress_unmonitored",
		"in_memory_env_reads_without_file_open",
		"ipc_cross_process_taint",
	}
}

// IsCanaryPath reports whether path matches an explicitly configured canary
// path (exact file or directory prefix) or carries the "bl_canary" filename marker.
func IsCanaryPath(p string, canaryPaths []string) bool {
	if p == "" {
		return false
	}
	norm := cleanSlashPath(p)
	base := strings.ToLower(stdpath.Base(norm))
	if strings.Contains(base, "bl_canary") {
		return true
	}
	for _, c := range canaryPaths {
		nc := cleanSlashPath(c)
		if nc == "" || nc == "." {
			continue
		}
		if norm == nc || strings.HasPrefix(norm, nc+"/") {
			return true
		}
	}
	return false
}

func cleanSlashPath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	return stdpath.Clean(strings.ReplaceAll(s, "\\", "/"))
}

// ReadStepMarker reads a trimmed single-line CI step name from path, bounded to
// 256 bytes so a malformed marker file cannot stall or bloat event enrichment.
func ReadStepMarker(markerPath string) string {
	if markerPath == "" {
		return ""
	}
	f, err := os.Open(markerPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return ""
	}
	s := string(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// HasLSMBpf reports whether /sys/kernel/security/lsm content enables the bpf LSM.
func HasLSMBpf(data string) bool {
	for _, tok := range strings.Split(data, ",") {
		if strings.TrimSpace(tok) == "bpf" {
			return true
		}
	}
	return false
}

// ParseSudoOwner parses SUDO_UID and SUDO_GID values when bl-agent runs under
// sudo -n so private 0o600 files remain owned by the invoking non-root user
// instead of root-only. Returns ok=false for invalid or root-only values.
func ParseSudoOwner(uidStr, gidStr string) (uid, gid int, ok bool) {
	uid, err := strconv.Atoi(strings.TrimSpace(uidStr))
	if err != nil || uid <= 0 {
		return 0, 0, false
	}
	gid, err = strconv.Atoi(strings.TrimSpace(gidStr))
	if err != nil || gid < 0 {
		return 0, 0, false
	}
	return uid, gid, true
}

// JobCgroupPath returns the cgroupv2 path of the current process for scoping
// the enforce hook to this job. ok=false on non-Linux, cgroupv1-only, masked
// hierarchies — and at the machine root, which must never be hooked (that
// would observe — and in Phase 2 gate — every job on the host).
func JobCgroupPath() (path string, ok bool) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", false
	}
	return ParseCgroupV2Path(string(b))
}

// ParseCgroupV2Path extracts the cgroupv2 path from /proc/self/cgroup
// content. Only the "0::/..." unified-hierarchy line counts.
func ParseCgroupV2Path(data string) (string, bool) {
	for _, ln := range strings.Split(data, "\n") {
		rest, found := strings.CutPrefix(ln, "0::")
		if !found || rest == "" || rest == "/" {
			continue
		}
		return "/sys/fs/cgroup" + rest, true
	}
	return "", false
}
