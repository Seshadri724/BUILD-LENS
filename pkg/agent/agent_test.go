package agent_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildlens/buildlens/pkg/agent"
)

func TestAgentStatsSerialization(t *testing.T) {
	st := agent.AgentStats{
		RuntimeMS:         1250,
		EventsTotal:       42,
		RingBufferDrops:   0,
		FileSize:          1024,
		AgentCPUTimeMS:    15,
		RingbufBytes:      agent.RingbufSizeBytes,
		ProbesAttached:    []string{"sched_process_exec", "sched_process_exit", "sys_enter_openat"},
		LSMBpf:            true,
		KnownBlindSpots:   agent.DefaultKnownBlindSpots(),
		KernelVersion:     "6.8.0-1014-azure",
		HeartbeatVerified: true,
		MapOverflows: map[string]uint64{
			"ringbuf_drop":       0,
			"pending_opens_full": 1,
			"connect_socks_full": 0,
			"send_socks_full":    0,
			"send_bytes_full":    2,
		},
		Counts: map[string]int{
			"exec":    10,
			"exit":    9,
			"open":    30,
			"connect": 2,
		},
	}

	data, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}

	var decoded agent.AgentStats
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}

	if decoded.EventsTotal != 42 {
		t.Errorf("events_total = %d, want 42", decoded.EventsTotal)
	}
	if decoded.RingBufferDrops != 0 {
		t.Errorf("ring_buffer_drops = %d, want 0", decoded.RingBufferDrops)
	}
	if decoded.RingbufBytes != 8*1024*1024 {
		t.Errorf("ringbuf_bytes = %d, want %d", decoded.RingbufBytes, 8*1024*1024)
	}
	if !decoded.LSMBpf || !decoded.HeartbeatVerified {
		t.Errorf("expected lsm_bpf=true and heartbeat_verified=true, got (%v, %v)", decoded.LSMBpf, decoded.HeartbeatVerified)
	}
	if decoded.MapOverflows["send_bytes_full"] != 2 || decoded.MapOverflows["pending_opens_full"] != 1 {
		t.Errorf("unexpected map_overflows: %+v", decoded.MapOverflows)
	}
	if decoded.KernelVersion != "6.8.0-1014-azure" {
		t.Errorf("kernel_version = %q, want %q", decoded.KernelVersion, "6.8.0-1014-azure")
	}
	if decoded.Counts["exec"] != 10 || decoded.Counts["exit"] != 9 {
		t.Errorf("unexpected counts: %+v", decoded.Counts)
	}
}

func TestIsCanaryPath(t *testing.T) {
	explicit := []string{"/tmp/decoy/id_rsa", `/tmp/win\canary_dir`}
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"empty path", "", false},
		{"bl_canary suffix", "/tmp/run/canary/.env.bl_canary", true},
		{"bl_canary uppercase", "/tmp/run/canary/TOKEN_BL_CANARY.txt", true},
		{"bl_canary dir only does not match normal child", "/tmp/bl_canary_dir/readme.md", false},
		{"explicit exact match", "/tmp/decoy/id_rsa", true},
		{"explicit normalized slash", "/tmp/decoy//id_rsa", true},
		{"explicit directory prefix", "/tmp/win/canary_dir/secret.env", true},
		{"unrelated env file", "/home/runner/.env", false},
		{"unrelated sibling prefix", "/tmp/decoy/id_rsa.pub", false},
	}
	for _, tc := range cases {
		if got := agent.IsCanaryPath(tc.path, explicit); got != tc.want {
			t.Errorf("%s: IsCanaryPath(%q) = %v, want %v", tc.name, tc.path, got, tc.want)
		}
	}
}

func TestReadStepMarker(t *testing.T) {
	if got := agent.ReadStepMarker(""); got != "" {
		t.Errorf("empty path: got %q, want empty", got)
	}

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	if got := agent.ReadStepMarker(missing); got != "" {
		t.Errorf("missing file: got %q, want empty", got)
	}

	single := filepath.Join(dir, "step.marker")
	if err := os.WriteFile(single, []byte("  Install dependencies\nignored second line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := agent.ReadStepMarker(single); got != "Install dependencies" {
		t.Errorf("single line: got %q, want %q", got, "Install dependencies")
	}

	crlf := filepath.Join(dir, "crlf.marker")
	if err := os.WriteFile(crlf, []byte("Build app\r\nmore"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := agent.ReadStepMarker(crlf); got != "Build app" {
		t.Errorf("crlf line: got %q, want %q", got, "Build app")
	}

	oversized := filepath.Join(dir, "long.marker")
	longContent := strings.Repeat("a", 400)
	if err := os.WriteFile(oversized, []byte(longContent), 0o600); err != nil {
		t.Fatal(err)
	}
	got := agent.ReadStepMarker(oversized)
	if len(got) != 256 {
		t.Errorf("oversized marker len = %d, want 256", len(got))
	}
}

func TestKnownBlindSpotsCompleteness(t *testing.T) {
	required := []string{
		"io_uring_unmonitored",
		"udp_egress_unmonitored",
		"in_memory_env_reads_without_file_open",
		"ipc_cross_process_taint",
	}
	got := agent.DefaultKnownBlindSpots()
	seen := make(map[string]bool, len(got))
	for _, s := range got {
		seen[s] = true
	}
	for _, req := range required {
		if !seen[req] {
			t.Errorf("DefaultKnownBlindSpots missing %q (got %v)", req, got)
		}
	}
	// Mutating returned slice must not affect subsequent calls.
	got[0] = "mutated"
	if agent.DefaultKnownBlindSpots()[0] == "mutated" {
		t.Errorf("DefaultKnownBlindSpots returned shared backing slice")
	}
}

func TestHasLSMBpf(t *testing.T) {
	cases := []struct {
		data string
		want bool
	}{
		{"lockdown,capability,landlock,yama,apparmor,bpf\n", true},
		{"bpf", true},
		{"lockdown,capability,yama,apparmor\n", false},
		{"lockdown,mybpf,apparmor\n", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := agent.HasLSMBpf(tc.data); got != tc.want {
			t.Errorf("HasLSMBpf(%q) = %v, want %v", tc.data, got, tc.want)
		}
	}
}

func TestParseSudoOwner(t *testing.T) {
	cases := []struct {
		uidStr, gidStr string
		wantUID        int
		wantGID        int
		wantOK         bool
	}{
		{"1001", "1001", 1001, 1001, true},
		{" 1000 ", " 0 ", 1000, 0, true},
		{"0", "0", 0, 0, false},
		{"-1", "1000", 0, 0, false},
		{"1000", "-1", 0, 0, false},
		{"", "1000", 0, 0, false},
		{"abc", "1000", 0, 0, false},
	}
	for _, tc := range cases {
		uid, gid, ok := agent.ParseSudoOwner(tc.uidStr, tc.gidStr)
		if uid != tc.wantUID || gid != tc.wantGID || ok != tc.wantOK {
			t.Errorf("ParseSudoOwner(%q, %q) = (%d, %d, %v), want (%d, %d, %v)",
				tc.uidStr, tc.gidStr, uid, gid, ok, tc.wantUID, tc.wantGID, tc.wantOK)
		}
	}
}

func TestRecordOptionsDefaults(t *testing.T) {
	if os.Getenv("BUILDLENS_RUN_EBPF_TESTS") != "1" {
		t.Skip("requires a privileged Linux eBPF environment; covered by live integration")
	}

	tempDir := t.TempDir()
	outPath := filepath.Join(tempDir, "events.jsonl")

	opts := agent.RecordOptions{
		OutPath:        outPath,
		Duration:       50 * time.Millisecond,
		Debug:          false,
		Probes:         "all",
		CanaryPaths:    []string{filepath.Join(tempDir, ".env.bl_canary")},
		StepMarkerPath: filepath.Join(tempDir, "step.marker"),
		HeartbeatPath:  filepath.Join(tempDir, "heartbeat"),
		Version:        "2.0.0-test",
	}

	// Should execute gracefully (either live or fail-open depending on OS/BTF)
	err := agent.Record(opts)
	if err != nil {
		t.Fatalf("Record failed: %v", err)
	}

	// Done marker should be created on exit
	donePath := outPath + ".done"
	if _, err := os.Stat(donePath); os.IsNotExist(err) {
		t.Errorf("expected done marker %s to exist", donePath)
	}
}
