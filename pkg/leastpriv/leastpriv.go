// Package leastpriv turns observed per-step env-var names and runtime activity
// into least-privilege secret-scoping YAML recommendations and a minimal
// sandbox-runtime policy JSON. Secret values are never accepted or emitted.
package leastpriv

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/buildlens/buildlens/pkg/runschema"
	"gopkg.in/yaml.v3"
)

// Recommendation captures env scoping suggestions for one CI step.
type Recommendation struct {
	StepName       string   `json:"step_name"`
	UnusedEnvNames []string `json:"unused_env_names,omitempty"`
	ActiveEnvNames []string `json:"active_env_names,omitempty"`
	HostsContacted []string `json:"hosts_contacted,omitempty"`
	SensitiveTiers []string `json:"sensitive_tiers,omitempty"`
	SuggestedYAML  string   `json:"suggested_yaml,omitempty"`
}

// Report aggregates least-privilege recommendations across all observed steps.
type Report struct {
	Recommendations []Recommendation `json:"recommendations"`
	TotalUnused     int              `json:"total_unused"`
	TotalInherited  int              `json:"total_inherited"`
	SandboxPolicy   string           `json:"sandbox_policy,omitempty"`
}

type mergedStep struct {
	name    string
	env     map[string]struct{}
	hosts   map[string]struct{}
	tiers   map[string]struct{}
	scripts map[string]struct{}
}

type sandboxNetwork struct {
	AllowedDomains []string `json:"allowedDomains"`
	DeniedDomains  []string `json:"deniedDomains"`
}

type sandboxFilesystem struct {
	DenyRead   []string `json:"denyRead"`
	AllowWrite []string `json:"allowWrite"`
	DenyWrite  []string `json:"denyWrite"`
}

type sandboxConfig struct {
	Network    sandboxNetwork    `json:"network"`
	Filesystem sandboxFilesystem `json:"filesystem"`
}

type yamlStep struct {
	Name string            `yaml:"name"`
	Env  map[string]string `yaml:"env"`
}

var defaultDenyRead = []string{
	".env",
	".env.*",
	".ssh",
	".aws",
	".git/config",
	".npmrc",
	".netrc",
}

var deploySecretSegments = []string{
	"DEPLOY", "AWS", "GCP", "GOOGLE", "AZURE", "KUBE", "KUBECONFIG",
	"DOCKER", "STRIPE", "SIGNING", "GPG", "RELEASE", "PUBLISH", "SSH",
	"SLACK", "DISCORD", "DATABASE", "DB", "PROD", "PRODUCTION",
	"OPENAI", "ANTHROPIC", "GEMINI", "CLOUDFLARE", "VERCEL", "FLY",
	"HEROKU", "SUPABASE", "TWILIO", "SENDGRID",
}

// Analyze inspects StepEnvSnapshots and correlated findings to identify env
// vars that can be scoped out of job-level env blocks, plus a minimal sandbox
// policy compatible with @anthropic-ai/sandbox-runtime conventions.
func Analyze(steps []runschema.StepEnvSnapshot, findings []runschema.Finding) Report {
	stepMap := make(map[string]*mergedStep)
	ensureStep := func(rawName string) *mergedStep {
		name := strings.TrimSpace(rawName)
		if name == "" {
			name = "(default)"
		}
		ms, ok := stepMap[name]
		if !ok {
			ms = &mergedStep{
				name:    name,
				env:     map[string]struct{}{},
				hosts:   map[string]struct{}{},
				tiers:   map[string]struct{}{},
				scripts: map[string]struct{}{},
			}
			stepMap[name] = ms
		}
		return ms
	}

	for _, s := range steps {
		ms := ensureStep(s.StepName)
		for _, env := range s.EnvNames {
			if clean := cleanEnvName(env); clean != "" {
				ms.env[clean] = struct{}{}
			}
		}
		for _, h := range s.HostsContacted {
			if norm := normalizeDomain(h); norm != "" {
				ms.hosts[norm] = struct{}{}
			}
		}
		for _, t := range s.SensitiveTiers {
			if t = strings.TrimSpace(t); t != "" {
				ms.tiers[t] = struct{}{}
			}
		}
		for _, sc := range s.PackageScripts {
			if sc = strings.TrimSpace(sc); sc != "" {
				ms.scripts[sc] = struct{}{}
			}
		}
	}

	flaggedHosts := map[string]struct{}{}
	flaggedEnvByStep := map[string]map[string]struct{}{}
	for _, f := range findings {
		host := normalizeDomain(f.Aggregatable.DestHost)
		if host != "" {
			flaggedHosts[host] = struct{}{}
		}
		if f.Context.StepName == "" && len(stepMap) == 0 {
			continue
		}
		ms := ensureStep(f.Context.StepName)
		if host != "" {
			ms.hosts[host] = struct{}{}
		}
		if tier := strings.TrimSpace(f.Aggregatable.FileTier); tier != "" {
			ms.tiers[tier] = struct{}{}
		}
		for _, env := range f.Context.EnvVars {
			clean := cleanEnvName(env)
			if clean == "" {
				continue
			}
			ms.env[clean] = struct{}{}
			if flaggedEnvByStep[ms.name] == nil {
				flaggedEnvByStep[ms.name] = map[string]struct{}{}
			}
			flaggedEnvByStep[ms.name][clean] = struct{}{}
		}
	}

	names := make([]string, 0, len(stepMap))
	for name := range stepMap {
		names = append(names, name)
	}
	slices.Sort(names)

	recs := make([]Recommendation, 0, len(names))
	allowedDomainsSet := map[string]struct{}{}
	totalInherited := 0
	totalUnused := 0

	for _, name := range names {
		ms := stepMap[name]
		envNames := sortedKeys(ms.env)
		hosts := sortedKeys(ms.hosts)
		tiers := sortedKeys(ms.tiers)
		scripts := sortedKeys(ms.scripts)

		for _, h := range hosts {
			if _, flagged := flaggedHosts[h]; !flagged && !isLoopbackIP(h) {
				allowedDomainsSet[h] = struct{}{}
			}
		}

		installStep := isInstallStep(name, scripts)
		deployStep := isDeployStep(name)
		var unused, active []string

		for _, env := range envNames {
			_, exposedInFinding := flaggedEnvByStep[name][env]
			switch {
			case len(hosts) == 0 && len(tiers) == 0:
				unused = append(unused, env)
			case installStep && !deployStep && (exposedInFinding || isUnusedOnInstall(env, hosts, scripts)):
				unused = append(unused, env)
			default:
				active = append(active, env)
			}
		}

		totalInherited += len(envNames)
		totalUnused += len(unused)

		rec := Recommendation{
			StepName:       name,
			UnusedEnvNames: unused,
			ActiveEnvNames: active,
			HostsContacted: hosts,
			SensitiveTiers: tiers,
		}
		if len(unused) > 0 {
			rec.SuggestedYAML = buildSuggestedYAML(name, unused)
		}
		recs = append(recs, rec)
	}

	policy := sandboxConfig{
		Network: sandboxNetwork{
			AllowedDomains: sortedKeysNonNil(allowedDomainsSet),
			DeniedDomains:  []string{},
		},
		Filesystem: sandboxFilesystem{
			DenyRead:   slices.Clone(defaultDenyRead),
			AllowWrite: []string{"."},
			DenyWrite:  []string{},
		},
	}
	policyBytes, _ := json.MarshalIndent(policy, "", "  ")

	return Report{
		Recommendations: recs,
		TotalUnused:     totalUnused,
		TotalInherited:  totalInherited,
		SandboxPolicy:   string(policyBytes),
	}
}

// RenderMarkdown renders least-privilege recommendations as concise Markdown.
// Secret values are never present in Report or output.
func RenderMarkdown(r Report) string {
	if len(r.Recommendations) == 0 && r.SandboxPolicy == "" {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### Secret Least-Privilege Report\n\n")
	if r.TotalInherited == 0 {
		sb.WriteString("No inherited sensitive environment variable names were observed.\n")
	} else {
		fmt.Fprintf(&sb, "**%d of %d** inherited sensitive env var binding(s) appear unused by the step that received them (names only — values are never captured).\n\n", r.TotalUnused, r.TotalInherited)
		sb.WriteString("| Step | Unused Env Candidates | Active Env | Hosts | Sensitive Tiers |\n")
		sb.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, rec := range r.Recommendations {
			fmt.Fprintf(&sb, "| `%s` | %s | %s | %s | %s |\n",
				sanitizeCell(rec.StepName),
				codeList(rec.UnusedEnvNames),
				codeList(rec.ActiveEnvNames),
				codeList(rec.HostsContacted),
				codeList(rec.SensitiveTiers))
		}
		for _, rec := range r.Recommendations {
			if rec.SuggestedYAML == "" {
				continue
			}
			fmt.Fprintf(&sb, "\n<details><summary>Suggested step-level env override for <code>%s</code></summary>\n\n```yaml\n%s```\n\n</details>\n",
				sanitizeHTML(rec.StepName), rec.SuggestedYAML)
		}
	}
	if r.SandboxPolicy != "" {
		sb.WriteString("\n<details><summary>Minimal sandbox policy (JSON)</summary>\n\n```json\n")
		sb.WriteString(r.SandboxPolicy)
		sb.WriteString("\n```\n\n</details>\n")
	}
	return sb.String()
}

// cleanEnvName ensures only the variable name (never a KEY=VALUE value) is kept.
func cleanEnvName(raw string) string {
	if i := strings.IndexByte(raw, '='); i >= 0 {
		raw = raw[:i]
	}
	return strings.ToUpper(strings.TrimSpace(raw))
}

func isInstallStep(stepName string, scripts []string) bool {
	if len(scripts) > 0 {
		return true
	}
	lower := strings.ToLower(stepName)
	for _, kw := range []string{"install", "npm ci", "pnpm", "yarn", "pip", "deps", "dependencies", "setup"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isDeployStep(stepName string) bool {
	lower := strings.ToLower(stepName)
	for _, kw := range []string{"deploy", "publish", "release"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isUnusedOnInstall(envName string, hosts, scripts []string) bool {
	upper := strings.ToUpper(envName)
	segments := strings.Split(upper, "_")
	for _, seg := range segments {
		if slices.Contains(deploySecretSegments, seg) {
			return true
		}
	}
	if strings.Contains(upper, "NPM_TOKEN") || strings.Contains(upper, "NODE_AUTH_TOKEN") {
		for _, h := range hosts {
			if strings.Contains(h, "npmjs") || strings.Contains(h, "yarnpkg") || strings.Contains(h, "npm.pkg.github.com") {
				return false
			}
		}
		return true
	}
	if strings.Contains(upper, "PYPI") {
		for _, h := range hosts {
			if strings.Contains(h, "pypi.org") || strings.Contains(h, "pythonhosted.org") {
				return false
			}
		}
		for _, sc := range scripts {
			if strings.HasPrefix(strings.ToLower(sc), "pip") || strings.HasPrefix(strings.ToLower(sc), "pypi") {
				return false
			}
		}
		return true
	}
	if upper == "GITHUB_TOKEN" || upper == "GH_TOKEN" {
		for _, h := range hosts {
			if h == "github.com" || h == "npm.pkg.github.com" || strings.HasSuffix(h, ".github.com") {
				return false
			}
		}
		return true
	}
	return false
}

func buildSuggestedYAML(stepName string, unused []string) string {
	envOverrides := make(map[string]string, len(unused))
	for _, name := range unused {
		envOverrides[name] = ""
	}
	snippet := []yamlStep{{
		Name: stepName,
		Env:  envOverrides,
	}}
	b, err := yaml.Marshal(snippet)
	if err != nil {
		return ""
	}
	return "# Scope out unused inherited secrets from job-level env:\n" + string(b)
}

func normalizeDomain(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

func isLoopbackIP(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func sortedKeysNonNil(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func codeList(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	escaped := make([]string, len(items))
	for i, it := range items {
		escaped[i] = "`" + sanitizeCell(it) + "`"
	}
	return strings.Join(escaped, ", ")
}

func sanitizeCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}

func sanitizeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}
