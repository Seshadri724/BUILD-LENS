package sarif

import (
	"strings"
	"testing"

	"github.com/buildlens/buildlens/pkg/runschema"
)

func TestStepSummaryStatesObservationLimits(t *testing.T) {
	clean := GenerateStepSummary(runschema.Manifest{
		Status:      "clean",
		AgentHealth: runschema.AgentHealth{EventsSeen: 12},
	})
	for _, want := range []string{"No configured findings", "not proof", "Events observed:** 12"} {
		if !strings.Contains(clean, want) {
			t.Errorf("clean summary missing %q:\n%s", want, clean)
		}
	}

	bytes := uint64(42)
	finding := runschema.Finding{
		Rule:     "TAINTED_EGRESS",
		Severity: "critical",
		Aggregatable: runschema.FindingAgg{
			Package:   runschema.PackageID{Ecosystem: "npm", Name: "demo", Version: "1.0.0"},
			DestHost:  "collector.example",
			FileTier:  "env",
			ElapsedMS: 7,
			BytesSent: &bytes,
		},
		Context: runschema.FindingContext{
			Path:         ".env",
			Dest:         "192.0.2.1:443",
			ProcessChain: []string{"node"},
			Attribution:  runschema.Attribution{Confidence: "probable", Lifecycle: "postinstall"},
		},
	}
	alert := GenerateStepSummary(runschema.Manifest{Status: "findings", Findings: []runschema.Finding{finding}})
	for _, want := range []string{"successful `openat`", "TCP Bytes Accepted", "Package Attribution Confidence", "not proof of data exfiltration"} {
		if !strings.Contains(alert, want) {
			t.Errorf("finding summary missing %q:\n%s", want, alert)
		}
	}
	for _, fake := range []string{"90%", "99%", "50%", "Sensitive File:", "Bytes Sent:**"} {
		if strings.Contains(alert, fake) {
			t.Errorf("finding summary contains unsupported claim %q:\n%s", fake, alert)
		}
	}
}
