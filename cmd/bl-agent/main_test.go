package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildlens/buildlens/pkg/runschema"
)

func TestScoreMissingEventFileReportsDegraded(t *testing.T) {
	tempDir := t.TempDir()
	outManifest := filepath.Join(tempDir, "manifest.json")
	missingFile := filepath.Join(tempDir, "does-not-exist.jsonl")

	err := score([]string{"-in", missingFile, "-out", outManifest})
	if err != nil {
		t.Fatalf("score command should succeed without crashing: %v", err)
	}

	b, err := os.ReadFile(outManifest)
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}

	var m runschema.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	if m.Status != "degraded" {
		t.Errorf("expected status 'degraded' when event file is missing, got %q", m.Status)
	}
	if !m.AgentHealth.Degraded {
		t.Errorf("expected AgentHealth.Degraded to be true")
	}
	if m.AgentHealth.DegradedReason == "" {
		t.Errorf("expected non-empty DegradedReason")
	}
}

func TestScoreEmptyPathReportsDegraded(t *testing.T) {
	tempDir := t.TempDir()
	outManifest := filepath.Join(tempDir, "manifest.json")

	err := score([]string{"-out", outManifest})
	if err != nil {
		t.Fatalf("score should succeed: %v", err)
	}

	b, err := os.ReadFile(outManifest)
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}

	var m runschema.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	if m.Status != "degraded" {
		t.Errorf("expected status 'degraded' when no -in flag passed, got %q", m.Status)
	}
}

func TestScoreStatsWithDropsReportsDegraded(t *testing.T) {
	tempDir := t.TempDir()
	outManifest := filepath.Join(tempDir, "manifest.json")
	eventsFile := filepath.Join(tempDir, "events.jsonl")
	statsFile := filepath.Join(tempDir, "stats.json")

	// Write 1 benign event
	if err := os.WriteFile(eventsFile, []byte("{\"type\":\"exec\",\"ts\":1,\"pid\":10,\"comm\":\"node\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Write stats with ring buffer drops
	statsJSON := `{"runtime_ms": 500, "events_total": 1, "ring_buffer_drops": 5}`
	if err := os.WriteFile(statsFile, []byte(statsJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	err := score([]string{"-in", eventsFile, "-stats", statsFile, "-out", outManifest})
	if err != nil {
		t.Fatalf("score failed: %v", err)
	}

	b, err := os.ReadFile(outManifest)
	if err != nil {
		t.Fatalf("manifest not written: %v", err)
	}

	var m runschema.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}

	if m.Status != "degraded" {
		t.Errorf("expected status 'degraded' when drops > 0, got %q", m.Status)
	}
	if !m.AgentHealth.Degraded {
		t.Errorf("expected AgentHealth.Degraded = true")
	}
	if m.AgentHealth.EventsDropped != 5 {
		t.Errorf("expected EventsDropped = 5, got %d", m.AgentHealth.EventsDropped)
	}
}

func TestScoreExpectHeartbeatAndV2Outputs(t *testing.T) {
	tempDir := t.TempDir()
	outManifest := filepath.Join(tempDir, "manifest.json")
	outDigest := filepath.Join(tempDir, "digest.json")
	outReceipt := filepath.Join(tempDir, "receipt.json")
	eventsFile := filepath.Join(tempDir, "events.jsonl")
	statsFile := filepath.Join(tempDir, "stats.json")
	summaryFile := filepath.Join(tempDir, "summary.md")

	if err := os.WriteFile(eventsFile, []byte("{\"kind\":\"exec\",\"ts\":10,\"pid\":100,\"comm\":\"node\",\"cmdline\":\"node --token=ghp_1234567890abcdefghijklmnop123456\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	statsJSON := `{"runtime_ms":100,"events_total":1,"heartbeat_verified":false,"probes_attached":["exec","openat"],"lsm_bpf":true,"ringbuf_bytes":8388608,"known_blind_spots":["io_uring_unmonitored"],"kernel_version":"6.8.0"}`
	if err := os.WriteFile(statsFile, []byte(statsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GITHUB_STEP_SUMMARY", summaryFile)
	t.Setenv("BUILDLENS_PUBLIC_REPO", "true")

	err := score([]string{
		"-in", eventsFile,
		"-stats", statsFile,
		"-out", outManifest,
		"-digest-out", outDigest,
		"-receipt-out", outReceipt,
		"-expect-heartbeat",
		"-summary-detail", "minimal",
	})
	if err != nil {
		t.Fatalf("score failed: %v", err)
	}

	b, err := os.ReadFile(outManifest)
	if err != nil {
		t.Fatal(err)
	}
	var m runschema.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Status != "degraded" {
		t.Fatalf("expected degraded when heartbeat missing, got %q", m.Status)
	}
	if !strings.Contains(m.AgentHealth.DegradedReason, "heartbeat_missing") {
		t.Errorf("expected heartbeat_missing in DegradedReason, got %q", m.AgentHealth.DegradedReason)
	}
	if !m.AgentHealth.Coverage.LSMBpf || m.AgentHealth.KernelVersion != "6.8.0" {
		t.Errorf("expected coverage/kernel propagated, got %+v", m.AgentHealth)
	}
	if _, err := os.Stat(outDigest); err != nil {
		t.Errorf("digest output missing: %v", err)
	}
	if _, err := os.Stat(outReceipt); err != nil {
		t.Errorf("receipt output missing: %v", err)
	}
	sumBytes, err := os.ReadFile(summaryFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sumBytes), "io_uring_unmonitored") {
		t.Errorf("summary missing blind spots:\n%s", string(sumBytes))
	}
}

func TestVersionCmdJSON(t *testing.T) {
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	cmdErr := versionCmd([]string{"-json"})
	w.Close()
	os.Stdout = orig
	if cmdErr != nil {
		t.Fatalf("versionCmd failed: %v", cmdErr)
	}
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)

	var out map[string]string
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("invalid version json %q: %v", buf.String(), err)
	}
	if out["ruleset_version"] != runschema.RulesetVersion || out["schema_version"] != runschema.SchemaVersion || out["version"] == "" {
		t.Fatalf("unexpected version payload: %+v", out)
	}
}

func TestV2SubcommandsRoundTrip(t *testing.T) {
	tempDir := t.TempDir()

	// diff: identical digests stay silent in markdown
	baseDigest := filepath.Join(tempDir, "base.json")
	headDigest := filepath.Join(tempDir, "head.json")
	diffOut := filepath.Join(tempDir, "diff.md")
	dJSON := `{"schema_version":"2","ruleset_version":"2.0.0","entries":[{"package":{"ecosystem":"npm","name":"demo","version":"1.0.0"},"dest_hosts":["registry.npmjs.org"],"connects":1}]}`
	if err := os.WriteFile(baseDigest, []byte(dJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headDigest, []byte(dJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := diffCmd([]string{"-base", baseDigest, "-head", headDigest, "-out", diffOut}); err != nil {
		t.Fatalf("diffCmd failed: %v", err)
	}
	if b, _ := os.ReadFile(diffOut); strings.TrimSpace(string(b)) != "" {
		t.Errorf("expected empty diff markdown for identical digests, got %q", string(b))
	}

	// leastpriv + receipt
	manifestPath := filepath.Join(tempDir, "manifest.json")
	lpOut := filepath.Join(tempDir, "lp.md")
	sandboxOut := filepath.Join(tempDir, "sandbox.json")
	receiptOut := filepath.Join(tempDir, "receipt.json")
	mJSON := `{"schema_version":"2","ruleset_version":"2.0.0","status":"clean","step_envs":[{"step_name":"test","env_names":["AWS_SECRET_ACCESS_KEY"]}]}`
	if err := os.WriteFile(manifestPath, []byte(mJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := leastprivCmd([]string{"-manifest", manifestPath, "-out", lpOut, "-sandbox-out", sandboxOut}); err != nil {
		t.Fatalf("leastprivCmd failed: %v", err)
	}
	if _, err := os.Stat(lpOut); err != nil {
		t.Errorf("leastpriv output missing: %v", err)
	}
	if _, err := os.Stat(sandboxOut); err != nil {
		t.Errorf("sandbox output missing: %v", err)
	}
	if err := receiptCmd([]string{"-manifest", manifestPath, "-out", receiptOut, "-subject", manifestPath}); err != nil {
		t.Fatalf("receiptCmd failed: %v", err)
	}
	if _, err := os.Stat(receiptOut); err != nil {
		t.Errorf("receipt output missing: %v", err)
	}

	// encrypt + hunt
	eventsPath := filepath.Join(tempDir, "events.jsonl")
	encPath := filepath.Join(tempDir, "events.jsonl.blenc")
	if err := os.WriteFile(eventsPath, []byte("{\"kind\":\"open\",\"ts\":1,\"pid\":10,\"comm\":\"node\",\"path\":\".env.bl_canary\",\"canary\":true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_BL_KEY", "test-passphrase-123")
	if err := encryptCmd([]string{"-in", eventsPath, "-out", encPath, "-passphrase-env", "TEST_BL_KEY"}); err != nil {
		t.Fatalf("encryptCmd failed: %v", err)
	}
	if err := huntCmd([]string{"-in", tempDir, "-rule", "CANARY_TRIGGERED", "-passphrase-env", "TEST_BL_KEY"}); err != nil {
		t.Fatalf("huntCmd failed: %v", err)
	}
}
