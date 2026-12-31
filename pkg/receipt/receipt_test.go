package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildlens/buildlens/pkg/runschema"
)

func TestBuildAndWriteReceiptHonestFields(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "package-lock.json")
	content := []byte(`{"lockfileVersion":3}` + "\n")
	if err := os.WriteFile(lockPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(content)

	m := runschema.Manifest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Status:         "findings",
		EventCount:     100,
		AgentHealth: runschema.AgentHealth{
			HeartbeatVerified: true,
			EventsSeen:        100,
			EventsDropped:     0,
			KernelVersion:     "6.8.0",
			Coverage: runschema.Coverage{
				ProbesAttached: []string{"sys_enter_openat2", "sys_enter_openat"},
				LSMBpf:         true,
				RingbufBytes:   8 * 1024 * 1024,
			},
		},
		Findings: []runschema.Finding{
			{
				Rule:     "TAINTED_EGRESS",
				Severity: "critical",
				Aggregatable: runschema.FindingAgg{
					Package:  runschema.PackageID{Ecosystem: "npm", Name: "evil", Version: "1.0.0"},
					DestHost: "evil.example",
					FileTier: "env",
				},
				Context: runschema.FindingContext{
					Path: "/repo/.env",
				},
			},
			{
				Rule:     "INSTALL_SCRIPT_EGRESS",
				Severity: "high",
				Aggregatable: runschema.FindingAgg{
					Package:  runschema.PackageID{Ecosystem: "npm", Name: "noisy", Version: "2.0.0"},
					DestHost: "cdn.example",
				},
			},
		},
		Agents: []runschema.AgentActivity{
			{
				Agent:       "claude-code",
				SecretFiles: []string{"/repo/.env", "/repo/.npmrc"},
				Hosts:       []string{"api.anthropic.com"},
			},
		},
	}

	fixed := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	r, err := Build(m, []string{lockPath}, Metadata{
		Repository:          "org/repo",
		CommitSHA:           "deadbeef",
		RunID:               "run-42",
		EnforcementBypassed: true,
		GeneratedAt:         fixed,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if r.Type != StatementType {
		t.Fatalf("_type = %q, want %q", r.Type, StatementType)
	}
	if r.PredicateType != PredicateType {
		t.Fatalf("predicateType = %q, want %q", r.PredicateType, PredicateType)
	}
	if len(r.Subject) != 1 || r.Subject[0].Name != "package-lock.json" || r.Subject[0].Digest["sha256"] != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("unexpected subject: %+v", r.Subject)
	}

	p := r.Predicate
	if p.GeneratedAt != "2026-12-31T12:00:00Z" || p.Repository != "org/repo" || p.CommitSHA != "deadbeef" || p.RunID != "run-42" {
		t.Fatalf("unexpected metadata: %+v", p)
	}
	if !p.HeartbeatVerified || !p.EnforcementBypassed || p.Degraded {
		t.Fatalf("unexpected flags: %+v", p)
	}
	if p.FindingsCount != 2 || p.CriticalCount != 1 || p.HighCount != 1 {
		t.Fatalf("unexpected finding counts: %+v", p)
	}
	if p.ObservedSensitiveOpens != 2 {
		t.Fatalf("ObservedSensitiveOpens = %d, want 2 (/repo/.env deduped + /repo/.npmrc)", p.ObservedSensitiveOpens)
	}
	wantBlindSpots := "io_uring_unmonitored,udp_egress_unmonitored,in_memory_env_reads_without_file_open,ipc_cross_process_taint"
	if strings.Join(p.KnownBlindSpots, ",") != wantBlindSpots {
		t.Fatalf("KnownBlindSpots = %v, want %s", p.KnownBlindSpots, wantBlindSpots)
	}
	if len(p.PackagesFlagged) != 2 || p.PackagesFlagged[0] != "npm:evil@1.0.0" || p.PackagesFlagged[1] != "npm:noisy@2.0.0" {
		t.Fatalf("PackagesFlagged = %v", p.PackagesFlagged)
	}
	if strings.Join(p.HostsObserved, ",") != "api.anthropic.com,cdn.example,evil.example" {
		t.Fatalf("HostsObserved = %v", p.HostsObserved)
	}

	outPath := filepath.Join(dir, "out", "receipt.json")
	if err := WriteFile(outPath, r); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "zero_secrets_touched") {
		t.Fatalf("receipt MUST NOT contain zero_secrets_touched:\n%s", string(raw))
	}
	var decoded Receipt
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("written receipt is invalid JSON: %v", err)
	}
	if decoded.Predicate.ObservedSensitiveOpens != 2 {
		t.Fatalf("decoded ObservedSensitiveOpens = %d, want 2", decoded.Predicate.ObservedSensitiveOpens)
	}
}

func TestBuildDegradedWhenDroppedOrReasonSet(t *testing.T) {
	m := runschema.Manifest{
		Status: "clean",
		AgentHealth: runschema.AgentHealth{
			DegradedReason: "heartbeat_missing",
			EventsSeen:     10,
			EventsDropped:  3,
			Coverage: runschema.Coverage{
				KnownBlindSpots: []string{"custom_blind_spot", "io_uring_unmonitored"},
			},
		},
		Digest: &runschema.BehaviorDigest{
			Entries: []runschema.BehaviorEntry{
				{
					Package:   runschema.PackageID{Ecosystem: "npm", Name: "pkg"},
					FileTiers: []string{"env", "ssh_key"},
					DestHosts: []string{"registry.npmjs.org"},
				},
			},
		},
	}

	r, err := Build(m, nil, Metadata{})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if !r.Predicate.Degraded {
		t.Fatal("expected Degraded=true when events dropped")
	}
	if r.Predicate.EventsDropped != 3 || r.Predicate.Coverage.EventsDropped != 3 {
		t.Fatalf("expected EventsDropped=3, got %d / %d", r.Predicate.EventsDropped, r.Predicate.Coverage.EventsDropped)
	}
	if len(r.Predicate.DegradedReasons) != 1 || r.Predicate.DegradedReasons[0] != "heartbeat_missing" {
		t.Fatalf("unexpected DegradedReasons: %v", r.Predicate.DegradedReasons)
	}
	if r.Predicate.ObservedSensitiveOpens != 2 {
		t.Fatalf("expected ObservedSensitiveOpens=2 from digest tiers, got %d", r.Predicate.ObservedSensitiveOpens)
	}
	if r.Subject == nil || len(r.Subject) != 0 {
		t.Fatalf("expected empty non-nil Subject slice, got %#v", r.Subject)
	}
	if strings.Join(r.Predicate.KnownBlindSpots, ",") != "custom_blind_spot,io_uring_unmonitored" {
		t.Fatalf("expected preserved custom KnownBlindSpots, got %v", r.Predicate.KnownBlindSpots)
	}
}
