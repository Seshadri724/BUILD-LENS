package leastpriv

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/buildlens/buildlens/pkg/runschema"
	"gopkg.in/yaml.v3"
)

func TestAnalyzeFlagsUnusedAndDeploySecretsWithoutValues(t *testing.T) {
	steps := []runschema.StepEnvSnapshot{
		{
			StepName:       "Run unit tests",
			EnvNames:       []string{"AWS_SECRET_ACCESS_KEY=super-secret-value", "STRIPE_SECRET_KEY"},
			HostsContacted: nil,
			SensitiveTiers: nil,
		},
		{
			StepName:       "Install dependencies",
			EnvNames:       []string{"AWS_SECRET_ACCESS_KEY", "DEPLOY_TOKEN", "NODE_AUTH_TOKEN", "GITHUB_TOKEN"},
			HostsContacted: []string{"registry.npmjs.org", "127.0.0.1:8080"},
			PackageScripts: []string{"postinstall"},
		},
		{
			StepName:       "Deploy production",
			EnvNames:       []string{"AWS_SECRET_ACCESS_KEY", "DEPLOY_TOKEN"},
			HostsContacted: []string{"api.aws.example.com"},
		},
	}
	findings := []runschema.Finding{
		{
			Rule:     "ENV_EXFIL",
			Severity: "high",
			Aggregatable: runschema.FindingAgg{
				DestHost: "evil.example",
			},
			Context: runschema.FindingContext{
				StepName: "Install dependencies",
				EnvVars:  []string{"DEPLOY_TOKEN"},
			},
		},
	}

	r := Analyze(steps, findings)
	if r.TotalInherited != 8 {
		t.Fatalf("TotalInherited = %d, want 8", r.TotalInherited)
	}
	if r.TotalUnused != 5 {
		t.Fatalf("TotalUnused = %d, want 5 (2 unit test + 3 install step)", r.TotalUnused)
	}
	if strings.Contains(r.SandboxPolicy, "super-secret-value") || strings.Contains(RenderMarkdown(r), "super-secret-value") {
		t.Fatal("secret value leaked into report!")
	}

	byName := map[string]Recommendation{}
	for _, rec := range r.Recommendations {
		byName[rec.StepName] = rec
	}

	unit := byName["Run unit tests"]
	if len(unit.UnusedEnvNames) != 2 || unit.UnusedEnvNames[0] != "AWS_SECRET_ACCESS_KEY" || unit.UnusedEnvNames[1] != "STRIPE_SECRET_KEY" {
		t.Fatalf("unexpected unit test unused env: %+v", unit)
	}
	if unit.SuggestedYAML == "" {
		t.Fatal("expected SuggestedYAML for unit test step")
	}
	var parsed []map[string]any
	if err := yaml.Unmarshal([]byte(unit.SuggestedYAML), &parsed); err != nil {
		t.Fatalf("SuggestedYAML is not valid YAML: %v\n%s", err, unit.SuggestedYAML)
	}

	install := byName["Install dependencies"]
	if strings.Join(install.UnusedEnvNames, ",") != "AWS_SECRET_ACCESS_KEY,DEPLOY_TOKEN,GITHUB_TOKEN" {
		t.Fatalf("unexpected install unused env: %+v", install.UnusedEnvNames)
	}
	if strings.Join(install.ActiveEnvNames, ",") != "NODE_AUTH_TOKEN" {
		t.Fatalf("unexpected install active env: %+v", install.ActiveEnvNames)
	}

	deploy := byName["Deploy production"]
	if len(deploy.UnusedEnvNames) != 0 || len(deploy.ActiveEnvNames) != 2 {
		t.Fatalf("deploy step should retain active secrets: %+v", deploy)
	}

	// Verify sandbox policy JSON structure and exclusion of flagged exfil host + loopback.
	var cfg sandboxConfig
	if err := json.Unmarshal([]byte(r.SandboxPolicy), &cfg); err != nil {
		t.Fatalf("invalid sandbox policy JSON: %v", err)
	}
	gotDomains := strings.Join(cfg.Network.AllowedDomains, ",")
	if gotDomains != "api.aws.example.com,registry.npmjs.org" {
		t.Fatalf("allowedDomains = %q, want api.aws.example.com,registry.npmjs.org", gotDomains)
	}
	denyJoined := strings.Join(cfg.Filesystem.DenyRead, ",")
	for _, required := range []string{".env", ".ssh", ".aws", ".git/config"} {
		if !strings.Contains(denyJoined, required) {
			t.Errorf("denyRead missing %q: %v", required, cfg.Filesystem.DenyRead)
		}
	}
	if len(cfg.Filesystem.AllowWrite) != 1 || cfg.Filesystem.AllowWrite[0] != "." {
		t.Fatalf("allowWrite = %v, want [\".\"]", cfg.Filesystem.AllowWrite)
	}

	md := RenderMarkdown(r)
	if !strings.Contains(md, "3 of 8") && !strings.Contains(md, "5 of 8") {
		t.Fatalf("markdown missing summary counts:\n%s", md)
	}
	if !strings.Contains(md, "AWS_SECRET_ACCESS_KEY") || !strings.Contains(md, "Minimal sandbox policy") {
		t.Fatalf("markdown missing expected sections:\n%s", md)
	}
}

func TestAnalyzeEmptyInputsProducesValidSandboxPolicy(t *testing.T) {
	r := Analyze(nil, nil)
	if r.TotalInherited != 0 || r.TotalUnused != 0 {
		t.Fatalf("expected zero counts, got %+v", r)
	}
	var cfg sandboxConfig
	if err := json.Unmarshal([]byte(r.SandboxPolicy), &cfg); err != nil {
		t.Fatalf("invalid sandbox policy JSON: %v", err)
	}
	if cfg.Network.AllowedDomains == nil || len(cfg.Network.AllowedDomains) != 0 {
		t.Fatalf("expected empty non-nil allowedDomains, got %#v", cfg.Network.AllowedDomains)
	}
	md := RenderMarkdown(r)
	if !strings.Contains(md, "No inherited sensitive environment variable names") {
		t.Fatalf("unexpected markdown for empty report:\n%s", md)
	}
}

func TestAnalyzeMergesDuplicateStepsAndDefaultsEmptyName(t *testing.T) {
	r := Analyze([]runschema.StepEnvSnapshot{
		{StepName: "", EnvNames: []string{"SECRET_A"}},
		{StepName: "  ", EnvNames: []string{"SECRET_B"}},
	}, nil)
	if len(r.Recommendations) != 1 || r.Recommendations[0].StepName != "(default)" {
		t.Fatalf("expected merged (default) step, got %+v", r.Recommendations)
	}
	if r.TotalUnused != 2 || r.TotalInherited != 2 {
		t.Fatalf("expected 2/2 unused, got %+v", r)
	}
}
