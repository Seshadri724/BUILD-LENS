// Package otel exports safe, metadata-only BuildLens findings as OTLP/HTTP JSON
// trace spans using only the Go standard library. Raw environment values and
// unredacted command lines are never included in payloads.
package otel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/buildlens/buildlens/pkg/runschema"
)

const defaultTimeout = 8 * time.Second

// ExportOptions configures an OTLP/HTTP JSON trace export.
type ExportOptions struct {
	Endpoint    string
	Headers     map[string]string
	ServiceName string
	Timeout     time.Duration
	HTTPClient  *http.Client
}

type otlpPayload struct {
	ResourceSpans []resourceSpan `json:"resourceSpans"`
}

type resourceSpan struct {
	Resource   resource    `json:"resource"`
	ScopeSpans []scopeSpan `json:"scopeSpans"`
}

type resource struct {
	Attributes []keyValue `json:"attributes"`
}

type scopeSpan struct {
	Scope instrumentationScope `json:"scope"`
	Spans []span               `json:"spans"`
}

type instrumentationScope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type span struct {
	TraceID           string     `json:"traceId"`
	SpanID            string     `json:"spanId"`
	ParentSpanID      string     `json:"parentSpanId,omitempty"`
	Name              string     `json:"name"`
	Kind              int        `json:"kind"`
	StartTimeUnixNano string     `json:"startTimeUnixNano"`
	EndTimeUnixNano   string     `json:"endTimeUnixNano"`
	Attributes        []keyValue `json:"attributes"`
	Status            spanStatus `json:"status"`
}

type spanStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitempty"`
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type anyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
	BoolValue   *bool   `json:"boolValue,omitempty"`
}

func strAttr(k, v string) keyValue {
	return keyValue{Key: k, Value: anyValue{StringValue: &v}}
}

func intAttr(k string, v int64) keyValue {
	s := strconv.FormatInt(v, 10)
	return keyValue{Key: k, Value: anyValue{IntValue: &s}}
}

func boolAttr(k string, v bool) keyValue {
	return keyValue{Key: k, Value: anyValue{BoolValue: &v}}
}

// BuildPayload serializes a BuildLens Manifest into a valid OTLP/HTTP JSON
// ExportTraceServiceRequest payload with deterministic trace and span IDs.
// Raw env values, file contents, and command lines are intentionally excluded.
func BuildPayload(m runschema.Manifest, serviceName string) []byte {
	svc := strings.TrimSpace(serviceName)
	if svc == "" {
		svc = "buildlens"
	}
	rulesetVer := m.RulesetVersion
	if rulesetVer == "" {
		rulesetVer = runschema.RulesetVersion
	}
	schemaVer := m.SchemaVersion
	if schemaVer == "" {
		schemaVer = runschema.SchemaVersion
	}
	degraded := m.AgentHealth.Degraded || m.Status == "degraded" || m.AgentHealth.EventsDropped > 0

	traceID := deterministicTraceID(m)
	rootSpanID := deterministicHex("root|"+traceID+"|"+m.Status, 8)
	baseNS := uint64(time.Now().UTC().UnixNano())

	rootStatus := spanStatus{Code: 1} // STATUS_CODE_OK
	if degraded {
		rootStatus = spanStatus{Code: 2, Message: "telemetry degraded"}
	} else if len(m.Findings) > 0 {
		rootStatus = spanStatus{Code: 2, Message: fmt.Sprintf("%d finding(s)", len(m.Findings))}
	}

	rootAttrs := []keyValue{
		strAttr("buildlens.status", m.Status),
		strAttr("buildlens.schema_version", schemaVer),
		strAttr("buildlens.ruleset_version", rulesetVer),
		boolAttr("buildlens.degraded", degraded),
		boolAttr("buildlens.heartbeat_verified", m.AgentHealth.HeartbeatVerified),
		intAttr("buildlens.events_seen", int64(m.AgentHealth.EventsSeen)),
		intAttr("buildlens.events_dropped", int64(m.AgentHealth.EventsDropped)),
		intAttr("buildlens.findings_count", int64(len(m.Findings))),
	}

	spans := make([]span, 0, len(m.Findings)+1)
	spans = append(spans, span{
		TraceID:           traceID,
		SpanID:            rootSpanID,
		Name:              "buildlens.run",
		Kind:              1, // SPAN_KIND_INTERNAL
		StartTimeUnixNano: strconv.FormatUint(baseNS, 10),
		EndTimeUnixNano:   strconv.FormatUint(baseNS+1_000_000, 10),
		Attributes:        rootAttrs,
		Status:            rootStatus,
	})

	for i, f := range m.Findings {
		spanSeed := fmt.Sprintf("finding|%s|%d|%s|%s|%s|%s",
			traceID, i, f.Rule, f.Context.Fingerprint, f.Aggregatable.DestHost, f.Context.ToolCallID)
		sid := deterministicHex(spanSeed, 8)

		durNS := uint64(1_000_000)
		if f.Aggregatable.ElapsedMS > 0 {
			durNS = uint64(f.Aggregatable.ElapsedMS) * 1_000_000
		}

		st := spanStatus{Code: 0}
		if f.Severity == "critical" || f.Severity == "high" {
			st = spanStatus{Code: 2, Message: f.Rule}
		}

		attrs := []keyValue{
			strAttr("buildlens.rule", f.Rule),
			strAttr("buildlens.severity", f.Severity),
			strAttr("buildlens.package", formatPackage(f.Aggregatable.Package)),
			strAttr("buildlens.file_tier", f.Aggregatable.FileTier),
			strAttr("buildlens.dest_host", f.Aggregatable.DestHost),
			strAttr("buildlens.step_name", f.Context.StepName),
			strAttr("buildlens.tool_call_id", f.Context.ToolCallID),
			boolAttr("buildlens.canary", f.Context.Canary),
			strAttr("buildlens.agent", f.Context.Agent),
			boolAttr("buildlens.degraded", degraded),
		}
		if f.Context.Fingerprint != "" {
			attrs = append(attrs, strAttr("buildlens.fingerprint", f.Context.Fingerprint))
		}
		if f.Context.Attribution.Lifecycle != "" {
			attrs = append(attrs, strAttr("buildlens.lifecycle", f.Context.Attribution.Lifecycle))
		}
		if f.Context.Attribution.Confidence != "" {
			attrs = append(attrs, strAttr("buildlens.confidence", f.Context.Attribution.Confidence))
		}
		if f.Aggregatable.ElapsedMS > 0 {
			attrs = append(attrs, intAttr("buildlens.elapsed_ms", f.Aggregatable.ElapsedMS))
		}
		if f.Aggregatable.BytesSent != nil {
			attrs = append(attrs, intAttr("buildlens.bytes_sent", int64(*f.Aggregatable.BytesSent)))
		}

		spans = append(spans, span{
			TraceID:           traceID,
			SpanID:            sid,
			ParentSpanID:      rootSpanID,
			Name:              "buildlens.finding." + f.Rule,
			Kind:              1,
			StartTimeUnixNano: strconv.FormatUint(baseNS, 10),
			EndTimeUnixNano:   strconv.FormatUint(baseNS+durNS, 10),
			Attributes:        attrs,
			Status:            st,
		})
	}

	payload := otlpPayload{
		ResourceSpans: []resourceSpan{{
			Resource: resource{
				Attributes: []keyValue{
					strAttr("service.name", svc),
					strAttr("service.version", rulesetVer),
					strAttr("telemetry.sdk.name", "buildlens"),
					strAttr("telemetry.sdk.language", "go"),
				},
			},
			ScopeSpans: []scopeSpan{{
				Scope: instrumentationScope{
					Name:    "github.com/buildlens/buildlens/pkg/otel",
					Version: rulesetVer,
				},
				Spans: spans,
			}},
		}},
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return []byte(`{"resourceSpans":[]}`)
	}
	return b
}

// Export sends an OTLP/HTTP JSON trace payload to opts.Endpoint.
// `/v1/traces` is appended only when the endpoint URL path is empty or `/`.
func Export(ctx context.Context, m runschema.Manifest, opts ExportOptions) error {
	endpoint, err := resolveTracesURL(opts.Endpoint)
	if err != nil {
		return err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body := BuildPayload(m, opts.ServiceName)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build otlp request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range opts.Headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("export otlp traces: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 || resp.StatusCode < 200 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("otlp export failed: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

func resolveTracesURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("otlp endpoint is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid otlp endpoint %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid otlp endpoint %q: must use http or https with host", raw)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/traces"
	}
	return u.String(), nil
}

func deterministicTraceID(m runschema.Manifest) string {
	parts := make([]string, 0, len(m.Findings)+5)
	parts = append(parts,
		"buildlens-trace",
		m.SchemaVersion,
		m.RulesetVersion,
		m.Status,
		strconv.Itoa(m.EventCount),
		strconv.FormatUint(m.AgentHealth.EventsSeen, 10),
		strconv.FormatUint(m.AgentHealth.EventsDropped, 10),
	)
	fps := make([]string, 0, len(m.Findings))
	for _, f := range m.Findings {
		fps = append(fps, strings.Join([]string{
			f.Rule,
			f.Severity,
			f.Context.Fingerprint,
			formatPackage(f.Aggregatable.Package),
			f.Aggregatable.FileTier,
			f.Aggregatable.DestHost,
			f.Context.StepName,
			f.Context.ToolCallID,
		}, "|"))
	}
	slices.Sort(fps)
	parts = append(parts, fps...)
	return deterministicHex(strings.Join(parts, "\n"), 16)
}

func deterministicHex(input string, numBytes int) string {
	sum := sha256.Sum256([]byte(input))
	if numBytes > len(sum) {
		numBytes = len(sum)
	}
	return hex.EncodeToString(sum[:numBytes])
}

func formatPackage(p runschema.PackageID) string {
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = "unknown"
	}
	out := name
	if eco := strings.TrimSpace(p.Ecosystem); eco != "" {
		out = eco + ":" + out
	}
	if ver := strings.TrimSpace(p.Version); ver != "" {
		out = out + "@" + ver
	}
	return out
}
