package otel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/buildlens/buildlens/pkg/runschema"
)

func sampleManifest() runschema.Manifest {
	bytes := uint64(4096)
	return runschema.Manifest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Status:         "findings",
		EventCount:     42,
		AgentHealth: runschema.AgentHealth{
			Degraded:          false,
			HeartbeatVerified: true,
			EventsSeen:        42,
			EventsDropped:     0,
		},
		Findings: []runschema.Finding{
			{
				Rule:     "CANARY_TRIGGERED",
				Severity: "critical",
				Aggregatable: runschema.FindingAgg{
					Package:   runschema.PackageID{Ecosystem: "npm", Name: "evil-pkg", Version: "1.2.3"},
					DestHost:  "api.github.com",
					FileTier:  "env",
					ElapsedMS: 125,
					BytesSent: &bytes,
				},
				Context: runschema.FindingContext{
					PID:         1234,
					Comm:        "node",
					Path:        "/home/runner/work/repo/.env.bl_canary",
					Cmdline:     "node index.js --token=ghp_superSecretShouldNeverExport",
					EnvVars:     []string{"AWS_SECRET_ACCESS_KEY"},
					Fingerprint: "abc123def4567890",
					StepName:    "Install dependencies",
					ToolCallID:  "call_xyz789",
					Canary:      true,
					Agent:       "claude-code",
					Attribution: runschema.Attribution{
						Confidence: "confirmed",
						Lifecycle:  "postinstall",
					},
				},
			},
		},
	}
}

func TestBuildPayloadDeterministicAndSafe(t *testing.T) {
	m := sampleManifest()
	b1 := BuildPayload(m, "buildlens-ci")
	b2 := BuildPayload(m, "buildlens-ci")

	raw := string(b1)
	if strings.Contains(raw, "ghp_superSecretShouldNeverExport") || strings.Contains(raw, "--token=") || strings.Contains(raw, "/home/runner/work/repo/.env.bl_canary") {
		t.Fatalf("payload leaked unsafe cmdline or path:\n%s", raw)
	}

	var p1, p2 otlpPayload
	if err := json.Unmarshal(b1, &p1); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}
	if err := json.Unmarshal(b2, &p2); err != nil {
		t.Fatalf("invalid OTLP JSON second call: %v", err)
	}

	spans1 := p1.ResourceSpans[0].ScopeSpans[0].Spans
	spans2 := p2.ResourceSpans[0].ScopeSpans[0].Spans
	if len(spans1) != 2 {
		t.Fatalf("expected root + 1 finding span, got %d", len(spans1))
	}
	if spans1[0].TraceID != spans2[0].TraceID || len(spans1[0].TraceID) != 32 {
		t.Fatalf("traceId not deterministic 32-hex: %q vs %q", spans1[0].TraceID, spans2[0].TraceID)
	}
	if spans1[0].SpanID != spans2[0].SpanID || spans1[1].SpanID != spans2[1].SpanID || len(spans1[1].SpanID) != 16 {
		t.Fatalf("spanId not deterministic 16-hex: %+v vs %+v", spans1[1].SpanID, spans2[1].SpanID)
	}
	if spans1[1].ParentSpanID != spans1[0].SpanID {
		t.Fatalf("finding span parentSpanId mismatch: %q != %q", spans1[1].ParentSpanID, spans1[0].SpanID)
	}

	attrs := attrMap(spans1[1].Attributes)
	checks := map[string]string{
		"buildlens.rule":         "CANARY_TRIGGERED",
		"buildlens.severity":     "critical",
		"buildlens.package":      "npm:evil-pkg@1.2.3",
		"buildlens.file_tier":    "env",
		"buildlens.dest_host":    "api.github.com",
		"buildlens.step_name":    "Install dependencies",
		"buildlens.tool_call_id": "call_xyz789",
		"buildlens.agent":        "claude-code",
		"buildlens.bytes_sent":   "4096",
	}
	for k, want := range checks {
		if got := attrs[k]; got != want {
			t.Errorf("attr %s = %q, want %q", k, got, want)
		}
	}
	if attrs["buildlens.canary"] != "true" {
		t.Errorf("buildlens.canary = %q, want true", attrs["buildlens.canary"])
	}
	if attrs["buildlens.degraded"] != "false" {
		t.Errorf("buildlens.degraded = %q, want false", attrs["buildlens.degraded"])
	}
	if spans1[1].Status.Code != 2 {
		t.Errorf("expected error status code 2 for critical finding, got %d", spans1[1].Status.Code)
	}
}

func TestExportAppendsV1TracesOnlyWhenRootOrEmpty(t *testing.T) {
	var gotPath, gotContentType, gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	m := sampleManifest()
	if err := Export(context.Background(), m, ExportOptions{
		Endpoint: srv.URL,
		Headers:  map[string]string{"Authorization": "Bearer test"},
	}); err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if gotPath != "/v1/traces" {
		t.Fatalf("path = %q, want /v1/traces", gotPath)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", gotContentType)
	}
	if gotAuth != "Bearer test" {
		t.Fatalf("Authorization = %q, want Bearer test", gotAuth)
	}
	if !json.Valid(gotBody) {
		t.Fatalf("exported body is not valid JSON: %s", string(gotBody))
	}

	// Custom path must NOT have /v1/traces appended.
	if err := Export(context.Background(), m, ExportOptions{
		Endpoint: srv.URL + "/custom/ingest",
	}); err != nil {
		t.Fatalf("Export custom path failed: %v", err)
	}
	if gotPath != "/custom/ingest" {
		t.Fatalf("custom path = %q, want /custom/ingest", gotPath)
	}

	// Root slash should become /v1/traces.
	if err := Export(context.Background(), m, ExportOptions{
		Endpoint: srv.URL + "/",
	}); err != nil {
		t.Fatalf("Export root slash failed: %v", err)
	}
	if gotPath != "/v1/traces" {
		t.Fatalf("root slash path = %q, want /v1/traces", gotPath)
	}
}

func TestExportErrorCases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("collector down"))
	}))
	defer srv.Close()

	err := Export(context.Background(), sampleManifest(), ExportOptions{Endpoint: srv.URL})
	if err == nil || !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "collector down") {
		t.Fatalf("expected HTTP 502 error, got %v", err)
	}
	if err := Export(context.Background(), sampleManifest(), ExportOptions{Endpoint: ""}); err == nil {
		t.Fatal("expected error for empty endpoint")
	}
	if err := Export(context.Background(), sampleManifest(), ExportOptions{Endpoint: "ftp://example.com"}); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
}

func attrMap(attrs []keyValue) map[string]string {
	out := make(map[string]string, len(attrs))
	for _, a := range attrs {
		switch {
		case a.Value.StringValue != nil:
			out[a.Key] = *a.Value.StringValue
		case a.Value.IntValue != nil:
			out[a.Key] = *a.Value.IntValue
		case a.Value.BoolValue != nil:
			if *a.Value.BoolValue {
				out[a.Key] = "true"
			} else {
				out[a.Key] = "false"
			}
		}
	}
	return out
}
