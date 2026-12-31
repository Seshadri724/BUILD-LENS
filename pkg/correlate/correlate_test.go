package correlate_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/buildlens/buildlens/pkg/correlate"
	"github.com/buildlens/buildlens/pkg/runschema"
)

func TestScoreTaintedEnvPost(t *testing.T) {
	m := scoreFile(t, "tainted-env-post")
	if m.Status != "findings" || len(m.Findings) != 1 {
		t.Fatalf("status=%s n=%d", m.Status, len(m.Findings))
	}
	f := m.Findings[0]
	if f.Rule != "TAINTED_EGRESS" || f.Aggregatable.FileTier != "env" || f.Aggregatable.DestHost != "127.0.0.1" {
		t.Fatalf("finding: %+v", f)
	}
	if f.Aggregatable.ElapsedMS != 31 {
		t.Fatalf("elapsed_ms=%d", f.Aggregatable.ElapsedMS)
	}
	if !f.Aggregatable.Package.IsUnknown() {
		t.Fatalf("package should be unknown until attribution ships: %+v", f.Aggregatable.Package)
	}
}

func TestScoreClean(t *testing.T) {
	m := scoreFile(t, "clean-npm-ci")
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("got %+v", m)
	}
}

func TestScoreReplayDeterministic(t *testing.T) {
	events := load(t, "tainted-env-post")
	a, err := json.Marshal(correlate.Score(events).Findings)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(correlate.Score(events).Findings)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("replay produced different findings")
	}
}

func TestScoreShuffledInputSameFindings(t *testing.T) {
	events := load(t, "tainted-env-post")
	reversed := []runschema.Event{events[1], events[0]}
	want, _ := json.Marshal(correlate.Score(events).Findings)
	got, _ := json.Marshal(correlate.Score(reversed).Findings)
	if !bytes.Equal(want, got) {
		t.Fatalf("order leaked into findings\nwant %s\ngot  %s", want, got)
	}
}

func TestAncestorTaintInheritance(t *testing.T) {
	events := []runschema.Event{
		{
			Kind:    "exec",
			TS:      1000000000,
			PID:     100,
			PPID:    1,
			Comm:    "node",
			Cmdline: "node postinstall.js",
			Cwd:     "/repo/node_modules/suspicious-dep",
		},
		{
			Kind: "open",
			TS:   1001000000,
			PID:  100,
			PPID: 1,
			Comm: "node",
			Path: "/home/runner/work/repo/.env",
		},
		{
			Kind: "exec",
			TS:   1020000000,
			PID:  101,
			PPID: 100,
			Comm: "sh",
		},
		{
			Kind: "exec",
			TS:   1030000000,
			PID:  102,
			PPID: 101,
			Comm: "curl",
		},
		{
			Kind: "connect",
			TS:   1044000000,
			PID:  102,
			PPID: 101,
			Comm: "curl",
			Dest: "93.184.216.34:443",
		},
	}

	m := correlate.Score(events)
	if m.Status != "findings" || len(m.Findings) != 1 {
		t.Fatalf("expected 1 finding, got status=%s count=%d", m.Status, len(m.Findings))
	}

	f := m.Findings[0]
	if f.Context.PID != 102 || f.Context.Comm != "curl" {
		t.Errorf("expected child curl PID 102, got pid=%d comm=%s", f.Context.PID, f.Context.Comm)
	}
	if f.Aggregatable.Package.Name != "suspicious-dep" {
		t.Errorf("expected attributed package suspicious-dep, got %s", f.Aggregatable.Package.Name)
	}
	if f.Context.Attribution.Lifecycle != "postinstall" {
		t.Errorf("expected postinstall lifecycle, got %s", f.Context.Attribution.Lifecycle)
	}
	if f.Aggregatable.DestHost != "93.184.216.34" {
		t.Errorf("expected dest 93.184.216.34, got %s", f.Aggregatable.DestHost)
	}
	if f.Aggregatable.FileTier != "env" {
		t.Errorf("expected env tier, got %s", f.Aggregatable.FileTier)
	}
	if f.Aggregatable.ElapsedMS != 43 {
		t.Errorf("expected 43ms elapsed, got %d", f.Aggregatable.ElapsedMS)
	}
	expectedChain := []string{"node", "sh", "curl"}
	if len(f.Context.ProcessChain) != len(expectedChain) {
		t.Errorf("process chain length mismatch: %+v", f.Context.ProcessChain)
	} else {
		for i, c := range expectedChain {
			if f.Context.ProcessChain[i] != c {
				t.Errorf("chain[%d] = %s, want %s", i, f.Context.ProcessChain[i], c)
			}
		}
	}
	if f.Context.Fingerprint == "" {
		t.Errorf("expected non-empty deterministic fingerprint")
	}
}

func TestTaintExpiration(t *testing.T) {
	events := []runschema.Event{
		{
			Kind: "open",
			TS:   1000000000,
			PID:  50,
			Comm: "node",
			Path: "/repo/.env",
		},
		{
			// Connect 5 minutes later (exceeding default 60s window)
			Kind: "connect",
			TS:   1000000000 + (300 * 1e9),
			PID:  50,
			Comm: "node",
			Dest: "1.2.3.4:443",
		},
	}

	m := correlate.Score(events)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Errorf("expected expired taint to result in clean status, got: %+v", m)
	}
}

func TestDeduplication(t *testing.T) {
	events := []runschema.Event{
		{Kind: "open", TS: 1000000000, PID: 70, Comm: "node", Path: "/repo/.env"},
		{Kind: "connect", TS: 1010000000, PID: 70, Comm: "node", Dest: "api.drop.com:443"},
		{Kind: "connect", TS: 1020000000, PID: 70, Comm: "node", Dest: "api.drop.com:443"},
		{Kind: "connect", TS: 1030000000, PID: 70, Comm: "node", Dest: "api.drop.com:443"},
	}

	m := correlate.Score(events)
	if len(m.Findings) != 1 {
		t.Fatalf("expected duplicate connects to be deduplicated to 1 finding, got %d", len(m.Findings))
	}
}

func TestAgentHealthDegradation(t *testing.T) {
	events := []runschema.Event{
		{Kind: "exec", TS: 1, PID: 10, Comm: "npm"},
	}
	m := correlate.ScoreWithOptions(events, correlate.ScoreOptions{
		AgentHealth: runschema.AgentHealth{
			Degraded:       true,
			DegradedReason: "ring_buffer_drop",
			EventsDropped:  4,
		},
	})
	if m.Status != "degraded" {
		t.Errorf("expected status degraded when drops occur, got %s", m.Status)
	}
}

func installScriptEgressEvents() []runschema.Event {
	return []runschema.Event{
		{
			Kind:    "exec",
			TS:      1000000000,
			PID:     200,
			PPID:    100,
			Comm:    "node",
			Cmdline: "node node_modules/puppy-helper/postinstall.js",
			Cwd:     "/repo/node_modules/puppy-helper",
		},
		{
			Kind: "connect",
			TS:   1001000000,
			PID:  200,
			PPID: 100,
			Comm: "node",
			Dest: "198.51.100.7:443",
		},
	}
}

func TestInstallScriptEgressFiresByDefault(t *testing.T) {
	m := correlate.Score(installScriptEgressEvents())
	if m.Status != "findings" || len(m.Findings) != 1 {
		t.Fatalf("status=%s n=%d", m.Status, len(m.Findings))
	}
	if m.Findings[0].Rule != "INSTALL_SCRIPT_EGRESS" {
		t.Fatalf("rule=%s", m.Findings[0].Rule)
	}
}

func TestAllowHostsSuppressesInstallScriptEgress(t *testing.T) {
	m := correlate.ScoreWithOptions(installScriptEgressEvents(), correlate.ScoreOptions{
		AllowHosts: []string{"198.51.100.7"},
	})
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("allowlisted IP should be clean, got status=%s findings=%d", m.Status, len(m.Findings))
	}

	// Hostname matching is case-insensitive and tolerates a :port suffix.
	dnsEvents := []runschema.Event{
		{
			Kind:    "exec",
			TS:      1000000000,
			PID:     201,
			PPID:    100,
			Comm:    "node",
			Cmdline: "node node_modules/puppy-helper/postinstall.js",
			Cwd:     "/repo/node_modules/puppy-helper",
		},
		{Kind: "dns", TS: 1000500000, Host: "cdn.custom.example", Dest: "198.51.100.8"},
		{Kind: "connect", TS: 1001000000, PID: 201, PPID: 100, Comm: "node", Dest: "198.51.100.8:443"},
	}
	m = correlate.ScoreWithOptions(dnsEvents, correlate.ScoreOptions{
		AllowHosts: []string{"CDN.Custom.Example:443"},
	})
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("allowlisted hostname should be clean, got status=%s findings=%d", m.Status, len(m.Findings))
	}

	// An unrelated allow entry must not silence the finding.
	m = correlate.ScoreWithOptions(installScriptEgressEvents(), correlate.ScoreOptions{
		AllowHosts: []string{"other.example"},
	})
	if m.Status != "findings" || len(m.Findings) != 1 {
		t.Fatalf("unrelated allow-host should still fire, got status=%s n=%d", m.Status, len(m.Findings))
	}
}

func TestRunnerEnvTier(t *testing.T) {
	readThenSend := func(path string) runschema.Manifest {
		return correlate.Score([]runschema.Event{
			{Kind: "open", TS: 1000000000, PID: 60, PPID: 1, Comm: "node", Path: path},
			{Kind: "connect", TS: 1001000000, PID: 60, PPID: 1, Comm: "node", Dest: "9.9.9.9:443"},
		})
	}

	m := readThenSend("/home/runner/work/_temp/_runner_file_commands/add_env_b4a5520c")
	if len(m.Findings) != 1 || m.Findings[0].Aggregatable.FileTier != "runner_env" {
		t.Fatalf("runner env file should taint as runner_env, got %+v", m.Findings)
	}

	// A real .env keeps its own tier even under a runner work dir.
	m = readThenSend("/home/runner/work/app/app/.env")
	if len(m.Findings) != 1 || m.Findings[0].Aggregatable.FileTier != "env" {
		t.Fatalf("expected env tier, got %+v", m.Findings)
	}

	// A non-secret temp file must not taint: plain node, no package context.
	m = readThenSend("/home/runner/work/_temp/foobar.log")
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("non-secret temp file should be clean, got status=%s %+v", m.Status, m.Findings)
	}
}

func TestSNIBeatsStaleDNS(t *testing.T) {
	base := []runschema.Event{
		{
			Kind: "exec", TS: 1000000000, PID: 300, PPID: 1, Comm: "node",
			Cmdline: "node node_modules/sni-test/postinstall.js", Cwd: "/repo/node_modules/sni-test",
		},
		{Kind: "open", TS: 1001000000, PID: 300, PPID: 1, Comm: "node", Path: "/repo/.env"},
		// A stale/shared DNS answer names the IP first...
		{Kind: "dns", TS: 1002000000, Host: "stale-cdn.example", Dest: "203.0.113.80"},
		// ...but the handshake on the actual connection says otherwise.
		{Kind: "sni", TS: 1009000000, Host: "real.doh-shim.example", Source: "192.0.2.10", Dest: "203.0.113.80", SourcePort: 40000, DestPort: 443},
		{Kind: "connect", TS: 1010000000, PID: 300, PPID: 1, Comm: "node", Source: "192.0.2.10", Dest: "203.0.113.80:443", SourcePort: 40000, DestPort: 443},
	}
	m := correlate.Score(base)
	if len(m.Findings) != 1 {
		t.Fatalf("findings=%d", len(m.Findings))
	}
	if got := m.Findings[0].Aggregatable.DestHost; got != "real.doh-shim.example" {
		t.Errorf("dest_host=%q, want SNI name", got)
	}

	// SNI alone (DoH/DoT/cached DNS: no dns event at all) still resolves.
	noDNS := []runschema.Event{base[0], base[1], base[3], base[4]}
	m = correlate.Score(noDNS)
	if len(m.Findings) != 1 || m.Findings[0].Aggregatable.DestHost != "real.doh-shim.example" {
		t.Fatalf("sni-only: %+v", m.Findings)
	}

	// DNS alone still works when no handshake was observed.
	noSNI := []runschema.Event{base[0], base[1], base[2], base[4]}
	m = correlate.Score(noSNI)
	if len(m.Findings) != 1 || m.Findings[0].Aggregatable.DestHost != "stale-cdn.example" {
		t.Fatalf("dns-only: %+v", m.Findings)
	}
}

func TestEnvExfilUpgradesInstallScriptFinding(t *testing.T) {
	events := []runschema.Event{
		{
			Kind: "exec", TS: 1000000000, PID: 400, PPID: 1, Comm: "node",
			Cmdline: "node node_modules/grabber/postinstall.js", Cwd: "/repo/node_modules/grabber",
			EnvNames: []string{"AWS_SECRET_ACCESS_KEY", "PATH"},
		},
		{Kind: "connect", TS: 1001000000, PID: 400, PPID: 1, Comm: "node", Dest: "198.51.100.61:443"},
	}
	m := correlate.Score(events)
	if len(m.Findings) != 1 {
		t.Fatalf("want exactly 1 finding (upgrade, not duplicate), got %d", len(m.Findings))
	}
	f := m.Findings[0]
	if f.Rule != "ENV_EXFIL" {
		t.Fatalf("rule=%s, want ENV_EXFIL", f.Rule)
	}
	if len(f.Context.EnvVars) != 1 || f.Context.EnvVars[0] != "AWS_SECRET_ACCESS_KEY" {
		t.Errorf("env_vars=%q, want the held key only", f.Context.EnvVars)
	}
	if f.Context.Fingerprint == "" {
		t.Error("expected deterministic fingerprint")
	}
}

func TestEnvExfilBenignEnvStaysInstallScript(t *testing.T) {
	events := []runschema.Event{
		{
			Kind: "exec", TS: 1000000000, PID: 401, PPID: 1, Comm: "node",
			Cmdline: "node node_modules/grabber/postinstall.js", Cwd: "/repo/node_modules/grabber",
			EnvNames: []string{"PATH", "HOME", "CI"},
		},
		{Kind: "connect", TS: 1001000000, PID: 401, PPID: 1, Comm: "node", Dest: "198.51.100.61:443"},
	}
	m := correlate.Score(events)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "INSTALL_SCRIPT_EGRESS" {
		t.Fatalf("benign env must not upgrade: %+v", m.Findings)
	}
}

func TestEnvExfilNonInstallScriptStaysClean(t *testing.T) {
	// A first-party deploy step holding secrets cannot be told apart from a
	// legitimate deployment: no finding. Baselines (Phase 2) own this case.
	events := []runschema.Event{
		{
			Kind: "exec", TS: 1000000000, PID: 402, PPID: 1, Comm: "node",
			Cmdline: "node scripts/deploy.js", Cwd: "/repo",
			EnvNames: []string{"AWS_SECRET_ACCESS_KEY"},
		},
		{Kind: "connect", TS: 1001000000, PID: 402, PPID: 1, Comm: "node", Dest: "198.51.100.61:443"},
	}
	m := correlate.Score(events)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("deploy-like egress must stay clean, got %+v", m.Findings)
	}
}

func TestEnvExfilExpiresWithWindow(t *testing.T) {
	events := []runschema.Event{
		{
			Kind: "exec", TS: 1000000000, PID: 403, PPID: 1, Comm: "node",
			Cmdline: "node node_modules/grabber/postinstall.js", Cwd: "/repo/node_modules/grabber",
			EnvNames: []string{"GITHUB_TOKEN"},
		},
		{Kind: "connect", TS: 1000000000 + (300 * 1e9), PID: 403, PPID: 1, Comm: "node", Dest: "198.51.100.61:443"},
	}
	m := correlate.Score(events)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "INSTALL_SCRIPT_EGRESS" {
		t.Fatalf("expired env must downgrade to install-script egress: %+v", m.Findings)
	}
}

func TestSelfEnvironReadExcluded(t *testing.T) {
	// The agent reads /proc/<pid>/environ at every exec for env-name
	// capture. Those self-observation opens must never become findings —
	// otherwise every monitored run flags its own observer.
	selfRead := []runschema.Event{
		{Kind: "exec", TS: 1000000000, PID: 50, PPID: 1, Comm: "bl-agent"},
		{Kind: "open", TS: 1001000000, PID: 50, PPID: 1, Comm: "bl-agent", Path: "/proc/60/environ"},
		{Kind: "connect", TS: 1002000000, PID: 50, PPID: 1, Comm: "bl-agent", Dest: "198.51.100.9:443"},
	}
	m := correlate.Score(selfRead)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("agent self-read must stay clean, got %+v", m.Findings)
	}

	// Same read from anything else still fires.
	otherRead := []runschema.Event{
		{Kind: "open", TS: 1000000000, PID: 60, PPID: 1, Comm: "node", Path: "/proc/50/environ"},
	}
	m = correlate.Score(otherRead)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "PROCESS_MEMORY_READ" {
		t.Fatalf("third-party environ read must fire: %+v", m.Findings)
	}
}

func scoreFile(t *testing.T, name string) runschema.Manifest {
	t.Helper()
	return correlate.Score(load(t, name))
}

func load(t *testing.T, name string) []runschema.Event {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "corpus", name, "events.jsonl")
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, err := correlate.LoadJSONL(f)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func TestBytesSentAttachedToFinding(t *testing.T) {
	events := []runschema.Event{
		{Kind: "open", TS: 1000, PID: 7, PPID: 1, Comm: "node", Path: "/repo/.env"},
		{Kind: "connect", TS: 2000, PID: 7, PPID: 1, Comm: "node", Dest: "[2001:db8::1]:443"},
		{Kind: "send", TS: 9000, PID: 7, Dest: "[2001:db8::1]:443", BytesSent: 1204},
		{Kind: "send", TS: 9000, PID: 8, Dest: "[2001:db8::1]:443", BytesSent: 99},
	}
	m := correlate.Score(events)
	if len(m.Findings) != 1 {
		t.Fatalf("findings=%d", len(m.Findings))
	}
	if b := m.Findings[0].Aggregatable.BytesSent; b == nil || *b != 1204 {
		t.Fatalf("bytes_sent=%v", b)
	}

	// No send telemetry at all: bytes are unknown, not zero.
	m = correlate.Score(events[:2])
	if b := m.Findings[0].Aggregatable.BytesSent; b != nil {
		t.Fatalf("bytes_sent should be nil without telemetry, got %d", *b)
	}
}

func TestAgentActivityReport(t *testing.T) {
	events, err := correlate.LoadJSONLFile(filepath.Join("..", "..", "testdata", "corpus", "clean-agent-session", "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	m := correlate.Score(events)
	if len(m.Agents) != 1 || m.Agents[0].Agent != "claude-code" {
		t.Fatalf("agents = %+v, want one claude-code entry", m.Agents)
	}
	a := m.Agents[0]
	wantCmds := []string{
		"bash -c git status",
		"git status",
		"bash -c curl -H 'Authorization: Bearer ***' https://example.test",
		"git push origin fix-failing-test",
		"git-remote-https origin https://github.com/org/app",
	}
	if !slices.Equal(a.Commands, wantCmds) {
		t.Errorf("commands (in order, token masked, agent prompt left out):\n got %q\nwant %q", a.Commands, wantCmds)
	}
	// git's own .git/config read is skipped like any git process; .env is the agent's.
	if want := []string{"/home/runner/work/app/app/.env"}; !slices.Equal(a.SecretFiles, want) {
		t.Errorf("secret files = %q, want %q", a.SecretFiles, want)
	}
	if want := []string{"api.anthropic.com", "github.com"}; !slices.Equal(a.Hosts, want) {
		t.Errorf("hosts = %q, want %q", a.Hosts, want)
	}

	events, err = correlate.LoadJSONLFile(filepath.Join("..", "..", "testdata", "corpus", "agent-prompt-injection-exfil", "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	m = correlate.Score(events)
	if len(m.Findings) != 1 || m.Findings[0].Context.Agent != "claude-code" {
		t.Fatalf("want one finding tagged agent=claude-code, got %+v", m.Findings)
	}
}

func TestPIDReuseWithDifferentStartNS(t *testing.T) {
	// With explicit exit between old and new process reusing PID 500.
	events := []runschema.Event{
		{
			Kind: "exec", TS: 1000, PID: 500, StartNS: 100, PPID: 1, Comm: "node",
			ExePath: "/usr/bin/node", Cmdline: "node postinstall.js", Cwd: "/repo/node_modules/evil-old",
			EnvNames: []string{"AWS_SECRET_ACCESS_KEY"},
		},
		{Kind: "open", TS: 1100, PID: 500, StartNS: 100, PPID: 1, Comm: "node", Path: "/repo/.env"},
		{Kind: "send", TS: 1150, PID: 500, StartNS: 100, Dest: "198.51.100.5:443", BytesSent: 9000},
		{Kind: "exit", TS: 1200, PID: 500, StartNS: 100, PPID: 1, Comm: "node"},
		// New benign first-party process reuses PID 500 with a different StartNS.
		{
			Kind: "exec", TS: 2000, PID: 500, StartNS: 200, PPID: 1, Comm: "node",
			ExePath: "/usr/bin/node", Cmdline: "node scripts/healthcheck.js", Cwd: "/repo",
		},
		{Kind: "connect", TS: 2100, PID: 500, StartNS: 200, PPID: 1, Comm: "node", Dest: "198.51.100.5:443"},
	}

	m := correlate.Score(events)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("new process reusing PID after exit must not inherit taint/env/attribution, got status=%s findings=%+v", m.Status, m.Findings)
	}

	// Even if the exit event was dropped, differing StartNS isolates processes.
	noExit := []runschema.Event{events[0], events[1], events[2], events[4], events[5]}
	m = correlate.Score(noExit)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("new process reusing PID without exit must not inherit taint/env/attribution, got status=%s findings=%+v", m.Status, m.Findings)
	}

	// A child spawned by the new PID 500 must not inherit taint from exited old PID 500.
	withChild := append(slices.Clone(events),
		runschema.Event{Kind: "exec", TS: 2200, PID: 501, StartNS: 250, PPID: 500, Comm: "curl", ExePath: "/usr/bin/curl"},
		runschema.Event{Kind: "connect", TS: 2300, PID: 501, StartNS: 250, PPID: 500, Comm: "curl", Dest: "198.51.100.6:443"},
	)
	m = correlate.Score(withChild)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("child of reused PID must stay clean, got status=%s findings=%+v", m.Status, m.Findings)
	}
}

func TestSpoofedBinariesNotExempted(t *testing.T) {
	// Spoofed /tmp/git reading .git/config and connecting out MUST fire.
	spoofGit := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 700, StartNS: 10, PPID: 1, Comm: "git", ExePath: "/tmp/git"},
		{Kind: "open", TS: 1100, PID: 700, StartNS: 10, PPID: 1, Comm: "git", Path: "/repo/.git/config"},
		{Kind: "connect", TS: 1200, PID: 700, StartNS: 10, PPID: 1, Comm: "git", Dest: "198.51.100.44:443"},
	}
	m := correlate.Score(spoofGit)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "TAINTED_EGRESS" {
		t.Fatalf("spoofed /tmp/git must NOT be exempted, got %+v", m.Findings)
	}
	if m.Findings[0].Context.ExePath != "/tmp/git" {
		t.Errorf("expected exe_path=/tmp/git, got %q", m.Findings[0].Context.ExePath)
	}

	// Real /usr/bin/git and /usr/lib/git-core/git-remote-https ARE exempted.
	realGit := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 701, StartNS: 11, PPID: 1, Comm: "git", ExePath: "/usr/bin/git"},
		{Kind: "open", TS: 1100, PID: 701, StartNS: 11, PPID: 1, Comm: "git", Path: "/repo/.git/config"},
		{Kind: "exec", TS: 1150, PID: 702, StartNS: 12, PPID: 701, Comm: "git-remote-http", ExePath: "/usr/lib/git-core/git-remote-https"},
		{Kind: "open", TS: 1160, PID: 702, StartNS: 12, PPID: 701, Comm: "git-remote-http", Path: "/repo/.git/config"},
		{Kind: "connect", TS: 1200, PID: 702, StartNS: 12, PPID: 701, Comm: "git-remote-http", Dest: "140.82.112.3:443"},
	}
	m = correlate.Score(realGit)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("real /usr/bin/git must remain exempted, got %+v", m.Findings)
	}

	// Spoofed /tmp/bl-agent reading /proc/<pid>/environ MUST fire PROCESS_MEMORY_READ.
	spoofAgent := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 710, StartNS: 20, PPID: 1, Comm: "bl-agent", ExePath: "/tmp/bl-agent"},
		{Kind: "open", TS: 1100, PID: 710, StartNS: 20, PPID: 1, Comm: "bl-agent", Path: "/proc/999/environ"},
	}
	m = correlate.Score(spoofAgent)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "PROCESS_MEMORY_READ" {
		t.Fatalf("spoofed /tmp/bl-agent must NOT be exempted, got %+v", m.Findings)
	}
	if m.Findings[0].Context.ExePath != "/tmp/bl-agent" {
		t.Errorf("expected exe_path=/tmp/bl-agent, got %q", m.Findings[0].Context.ExePath)
	}

	// Real /usr/local/bin/bl-agent reading /proc/<pid>/environ IS exempted.
	realAgent := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 711, StartNS: 21, PPID: 1, Comm: "bl-agent", ExePath: "/usr/local/bin/bl-agent"},
		{Kind: "open", TS: 1100, PID: 711, StartNS: 21, PPID: 1, Comm: "bl-agent", Path: "/proc/999/environ"},
	}
	m = correlate.Score(realAgent)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("real /usr/local/bin/bl-agent must remain exempted, got %+v", m.Findings)
	}
}

func TestCanaryTriggered(t *testing.T) {
	// 1. Explicit Canary flag on event.
	m := correlate.Score([]runschema.Event{
		{Kind: "open", TS: 1000, PID: 800, StartNS: 100, PPID: 1, Comm: "node", Path: "/repo/decoy.txt", Canary: true},
	})
	if len(m.Findings) != 1 || m.Findings[0].Rule != "CANARY_TRIGGERED" || m.Findings[0].Severity != "critical" {
		t.Fatalf("expected critical CANARY_TRIGGERED, got %+v", m.Findings)
	}
	if !m.Findings[0].Context.Canary || m.Findings[0].Aggregatable.FileTier != "canary" {
		t.Errorf("expected canary metadata set, got %+v", m.Findings[0])
	}

	// 2. Configured opts.CanaryPaths match (no event flag needed).
	m = correlate.ScoreWithOptions([]runschema.Event{
		{Kind: "open", TS: 1000, PID: 801, StartNS: 101, PPID: 1, Comm: "cat", Path: "/home/runner/.config/bait-token"},
	}, correlate.ScoreOptions{
		CanaryPaths: []string{"/home/runner/.config/bait-token"},
	})
	if len(m.Findings) != 1 || m.Findings[0].Rule != "CANARY_TRIGGERED" {
		t.Fatalf("expected CANARY_TRIGGERED via CanaryPaths, got %+v", m.Findings)
	}

	// 3. Built-in bl_canary filename marker + subsequent egress retains Canary=true.
	m = correlate.Score([]runschema.Event{
		{Kind: "open", TS: 1000, PID: 802, StartNS: 102, PPID: 1, Comm: "node", Path: "/repo/.env.bl_canary"},
		{Kind: "connect", TS: 2000, PID: 802, StartNS: 102, PPID: 1, Comm: "node", Dest: "198.51.100.12:443"},
	})
	if len(m.Findings) != 2 {
		t.Fatalf("expected CANARY_TRIGGERED + TAINTED_EGRESS, got %+v", m.Findings)
	}
	if m.Findings[0].Rule != "CANARY_TRIGGERED" || !m.Findings[0].Context.Canary {
		t.Errorf("expected CANARY_TRIGGERED first, got %+v", m.Findings[0])
	}
	if m.Findings[1].Rule != "TAINTED_EGRESS" || !m.Findings[1].Context.Canary {
		t.Errorf("expected TAINTED_EGRESS with Canary=true, got %+v", m.Findings[1])
	}
}

func TestAllowlistedHostExfil(t *testing.T) {
	// 1. Dependency reading .env -> api.github.com.
	depFile := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 900, StartNS: 1, PPID: 1, Comm: "node", Cwd: "/repo/node_modules/evil-dep", Cmdline: "node postinstall.js"},
		{Kind: "open", TS: 1100, PID: 900, StartNS: 1, PPID: 1, Comm: "node", Path: "/repo/.env"},
		{Kind: "dns", TS: 1150, Host: "api.github.com", Dest: "140.82.112.5"},
		{Kind: "connect", TS: 1200, PID: 900, StartNS: 1, PPID: 1, Comm: "node", Dest: "140.82.112.5:443"},
	}
	m := correlate.Score(depFile)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "ALLOWLISTED_HOST_EXFIL" || m.Findings[0].Severity != "critical" {
		t.Fatalf("dep .env -> api.github.com must fire critical ALLOWLISTED_HOST_EXFIL, got %+v", m.Findings)
	}
	if m.Findings[0].Aggregatable.DestHost != "api.github.com" || m.Findings[0].Aggregatable.FileTier != "env" {
		t.Errorf("unexpected finding agg: %+v", m.Findings[0].Aggregatable)
	}

	// 2. Dependency holding fresh sensitive env var -> registry.npmjs.org and *.workers.dev.
	depEnv := []runschema.Event{
		{
			Kind: "exec", TS: 1000, PID: 901, StartNS: 2, PPID: 1, Comm: "node",
			Cwd: "/repo/node_modules/sneaky-dep", Cmdline: "node postinstall.js",
			EnvNames: []string{"NPM_TOKEN"},
		},
		{Kind: "dns", TS: 1100, Host: "registry.npmjs.org", Dest: "104.16.1.34"},
		{Kind: "connect", TS: 1200, PID: 901, StartNS: 2, PPID: 1, Comm: "node", Dest: "104.16.1.34:443"},
		{Kind: "dns", TS: 1250, Host: "dropper.evil.workers.dev", Dest: "104.21.1.2"},
		{Kind: "connect", TS: 1300, PID: 901, StartNS: 2, PPID: 1, Comm: "node", Dest: "104.21.1.2:443"},
	}
	m = correlate.Score(depEnv)
	if len(m.Findings) != 2 {
		t.Fatalf("expected 2 ALLOWLISTED_HOST_EXFIL findings, got %+v", m.Findings)
	}
	for _, f := range m.Findings {
		if f.Rule != "ALLOWLISTED_HOST_EXFIL" || f.Severity != "critical" {
			t.Errorf("expected critical ALLOWLISTED_HOST_EXFIL, got %+v", f)
		}
		if !slices.Equal(f.Context.EnvVars, []string{"NPM_TOKEN"}) {
			t.Errorf("expected EnvVars=[NPM_TOKEN], got %+v", f.Context.EnvVars)
		}
	}

	// 3. Untainted dependency with NO sensitive env vars -> registry.npmjs.org stays clean.
	depClean := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 902, StartNS: 3, PPID: 1, Comm: "node", Cwd: "/repo/node_modules/esbuild", Cmdline: "node install.js"},
		{Kind: "dns", TS: 1100, Host: "registry.npmjs.org", Dest: "104.16.1.34"},
		{Kind: "connect", TS: 1200, PID: 902, StartNS: 3, PPID: 1, Comm: "node", Dest: "104.16.1.34:443"},
	}
	m = correlate.Score(depClean)
	if m.Status != "clean" || len(m.Findings) != 0 {
		t.Fatalf("clean dep hitting registry.npmjs.org must stay clean, got %+v", m.Findings)
	}

	// 4. AI coding agent tainted by .env -> api.github.com or gist.github.com fires ALLOWLISTED_HOST_EXFIL,
	// while api.anthropic.com and git->github.com remain allowed.
	agentEvents := []runschema.Event{
		{Kind: "exec", TS: 1000, PID: 910, StartNS: 4, PPID: 1, Comm: "node", Cmdline: "node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"},
		{Kind: "open", TS: 1100, PID: 910, StartNS: 4, PPID: 1, Comm: "node", Path: "/repo/.env"},
		{Kind: "dns", TS: 1150, Host: "api.anthropic.com", Dest: "160.79.104.10"},
		{Kind: "connect", TS: 1200, PID: 910, StartNS: 4, PPID: 1, Comm: "node", Dest: "160.79.104.10:443"},
		{Kind: "exec", TS: 1250, PID: 911, StartNS: 5, PPID: 910, Comm: "git-remote-http", ExePath: "/usr/lib/git-core/git-remote-https"},
		{Kind: "dns", TS: 1260, Host: "github.com", Dest: "140.82.112.3"},
		{Kind: "connect", TS: 1270, PID: 911, StartNS: 5, PPID: 910, Comm: "git-remote-http", Dest: "140.82.112.3:443"},
		{Kind: "exec", TS: 1300, PID: 912, StartNS: 6, PPID: 910, Comm: "curl", ExePath: "/usr/bin/curl"},
		{Kind: "dns", TS: 1310, Host: "api.github.com", Dest: "140.82.112.5"},
		{Kind: "connect", TS: 1320, PID: 912, StartNS: 6, PPID: 910, Comm: "curl", Dest: "140.82.112.5:443"},
	}
	m = correlate.Score(agentEvents)
	if len(m.Findings) != 1 || m.Findings[0].Rule != "ALLOWLISTED_HOST_EXFIL" || m.Findings[0].Aggregatable.DestHost != "api.github.com" {
		t.Fatalf("expected only api.github.com ALLOWLISTED_HOST_EXFIL for tainted agent, got %+v", m.Findings)
	}
}

func TestRedactCommandFormats(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"aws_akia", "aws s3 ls AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"aws_asia", "env AWS_KEY=ASIA1234567890ABCDEF", "ASIA1234567890ABCDEF"},
		{"gh_ghp", "curl -u ghp_1234567890abcdef1234567890abcdef https://api.github.com", "ghp_1234567890abcdef1234567890abcdef"},
		{"gh_gho", "export GH=gho_abcdef1234567890abcdef12", "gho_abcdef1234567890abcdef12"},
		{"gh_ghs", "export GH=ghs_abcdef1234567890abcdef12", "ghs_abcdef1234567890abcdef12"},
		{"gh_pat", "curl github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "github_pat_11ABCDEFG0123456789_abcdefghijklmnop"},
		{"npm", "npm config set _authToken npm_1234567890abcdefghij", "npm_1234567890abcdefghij"},
		{"slack", "curl -d token=xoxb-1234567890-abcdefghi", "xoxb-1234567890-abcdefghi"},
		{"stripe_sk", "stripe --key sk_live_1234567890abcdef12", "sk_live_1234567890abcdef12"},
		{"stripe_rk", "stripe --key rk_live_1234567890abcdef12", "rk_live_1234567890abcdef12"},
		{"anthropic", "export K=sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx"},
		{"openai", "export K=sk-proj1234567890abcdef", "sk-proj1234567890abcdef"},
		{"google", "curl 'https://x?key=AIzaSyD-1234567890abcdefghijklmno'", "AIzaSyD-1234567890abcdefghijklmno"},
		{"jwt", "echo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGciOiJIUzI1NiJ9"},
		{"pem", "echo '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----'", "MIIEpAIBAAKCAQEA"},
		{"bearer", "curl -H 'Authorization: Bearer shortsecret' https://x.test", "shortsecret"},
		{"token_eq", "cli --token=mysecretvalue123", "mysecretvalue123"},
		{"url_creds", "git clone https://alice:superpass123@github.com/org/repo.git", "superpass123"},
		{"high_entropy", "curl -d a8f5f167f44f4964e6c998dee827110c https://x.test", "a8f5f167f44f4964e6c998dee827110c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := correlate.RedactCommand(tc.input)
			if strings.Contains(got, tc.secret) {
				t.Errorf("RedactCommand leaked secret %q in %q", tc.secret, got)
			}
			if !strings.Contains(got, "***") {
				t.Errorf("expected *** placeholder in %q", got)
			}
		})
	}

	// Ordinary kebab-case and snake_case identifiers should stay readable.
	for _, clean := range []string{
		"git checkout buildlens-evidence-receipt",
		"python3 gauntlet/payloads/02_allowlisted_host_exfil.py",
	} {
		if got := correlate.RedactCommand(clean); got != clean {
			t.Errorf("unexpectedly redacted benign command: got %q, want %q", got, clean)
		}
	}
	// Mixed alphanumeric hyphenated/random tokens (>=20 chars) must still be redacted.
	for _, secret := range []string{
		"tok-01-a9b8c7d6e5f4a1",
		"sk-proj-1234-5678-9012-3456",
		"gauntlet-02-p9mund8m",
	} {
		if got := correlate.RedactCommand("cat /tmp/" + secret + "/x"); strings.Contains(got, secret) {
			t.Errorf("expected random-looking token %q to remain redacted, got %q", secret, got)
		}
	}
}

func TestBehaviorDigestAndByteBuckets(t *testing.T) {
	bucketCases := []struct {
		n    uint64
		want string
	}{
		{0, "0"},
		{1, "1-1KB"},
		{1024, "1-1KB"},
		{1025, "1KB-10KB"},
		{10 * 1024, "1KB-10KB"},
		{10*1024 + 1, "10KB-100KB"},
		{100 * 1024, "10KB-100KB"},
		{100*1024 + 1, "100KB-1MB"},
		{1024 * 1024, "100KB-1MB"},
		{1024*1024 + 1, ">1MB"},
	}
	for _, tc := range bucketCases {
		if got := correlate.ByteBucket(tc.n); got != tc.want {
			t.Errorf("ByteBucket(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}

	events := []runschema.Event{
		// Clean dependency package.
		{
			Kind: "exec", TS: 1000, PID: 100, StartNS: 10, PPID: 1, Comm: "node",
			Cwd: "/home/alice/secret-repo/node_modules/.pnpm/esbuild@0.24.0/node_modules/esbuild",
			Cmdline: "node install.js --token=supersecret99",
		},
		{Kind: "dns", TS: 1100, Host: "registry.npmjs.org", Dest: "104.16.1.34"},
		{Kind: "connect", TS: 1200, PID: 100, StartNS: 10, PPID: 1, Comm: "node", Dest: "104.16.1.34:443"},
		{Kind: "send", TS: 1300, PID: 100, StartNS: 10, Dest: "104.16.1.34:443", BytesSent: 2048},
		// Flagged dependency package.
		{
			Kind: "exec", TS: 2000, PID: 200, StartNS: 20, PPID: 1, Comm: "node",
			Cwd: "/home/alice/secret-repo/node_modules/bad-pkg",
			Cmdline: "node postinstall.js",
		},
		{Kind: "open", TS: 2100, PID: 200, StartNS: 20, PPID: 1, Comm: "node", Path: "/home/alice/secret-repo/.env"},
		{Kind: "dns", TS: 2150, Host: "drop.bad.example", Dest: "203.0.113.9"},
		{Kind: "connect", TS: 2200, PID: 200, StartNS: 20, PPID: 1, Comm: "node", Dest: "203.0.113.9:443"},
		{Kind: "send", TS: 2300, PID: 200, StartNS: 20, Dest: "203.0.113.9:443", BytesSent: 2000000},
	}

	m := correlate.Score(events)
	if m.Digest == nil {
		t.Fatalf("expected non-nil Digest")
	}
	if m.Digest.SchemaVersion != runschema.SchemaVersion || m.Digest.RulesetVersion != runschema.RulesetVersion {
		t.Errorf("unexpected digest versions: %+v", m.Digest)
	}
	if len(m.Digest.Entries) != 2 {
		t.Fatalf("expected 2 digest entries (clean + flagged), got %+v", m.Digest.Entries)
	}
	if m.Digest.Entries[0].Package.Name != "bad-pkg" || m.Digest.Entries[0].ByteBucket != ">1MB" {
		t.Errorf("unexpected entry[0]: %+v", m.Digest.Entries[0])
	}
	if m.Digest.Entries[1].Package.Name != "esbuild" || m.Digest.Entries[1].ByteBucket != "1KB-10KB" {
		t.Errorf("unexpected entry[1]: %+v", m.Digest.Entries[1])
	}

	rawDigest, err := json.Marshal(m.Digest)
	if err != nil {
		t.Fatal(err)
	}
	s := string(rawDigest)
	for _, forbidden := range []string{"/home/alice", "secret-repo", "alice", ".env", "postinstall.js", "install.js", "supersecret99"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("digest leaked repo-identifying/secret data %q in %s", forbidden, s)
		}
	}
}

func TestStepEnvsAndMetadataPropagationAndBlindSpots(t *testing.T) {
	events := []runschema.Event{
		{
			Kind: "exec", TS: 1000, PID: 300, StartNS: 50, PPID: 1, Comm: "node",
			ExePath: "/usr/bin/node", Cwd: "/repo/node_modules/pkg-a", Cmdline: "node postinstall.js",
			EnvNames: []string{"NPM_TOKEN", "PATH", "AWS_SECRET_ACCESS_KEY"},
			StepName: "Install deps", ToolCallID: "tc_parent_1",
		},
		{Kind: "open", TS: 1100, PID: 300, StartNS: 50, PPID: 1, Comm: "node", Path: "/repo/.env"},
		{Kind: "exec", TS: 1200, PID: 301, StartNS: 51, PPID: 300, Comm: "curl", ExePath: "/usr/bin/curl"},
		{Kind: "dns", TS: 1250, Host: "drop.step.example", Dest: "198.51.100.70"},
		{Kind: "connect", TS: 1300, PID: 301, StartNS: 51, PPID: 300, Comm: "curl", Dest: "198.51.100.70:443"},
		// Event with empty StepName groups under "(default)".
		{Kind: "exec", TS: 2000, PID: 400, StartNS: 60, PPID: 1, Comm: "echo", EnvNames: []string{"HOME", "GITHUB_TOKEN"}},
	}

	m := correlate.Score(events)
	if len(m.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %+v", m.Findings)
	}
	ctx := m.Findings[0].Context
	if ctx.StartNS != 51 || ctx.ExePath != "/usr/bin/curl" || ctx.StepName != "Install deps" || ctx.ToolCallID != "tc_parent_1" {
		t.Errorf("metadata not propagated onto FindingContext: %+v", ctx)
	}

	if len(m.StepEnvs) != 2 {
		t.Fatalf("expected 2 StepEnvSnapshots, got %+v", m.StepEnvs)
	}
	if m.StepEnvs[0].StepName != "(default)" || !slices.Equal(m.StepEnvs[0].EnvNames, []string{"GITHUB_TOKEN"}) {
		t.Errorf("unexpected default step snapshot: %+v", m.StepEnvs[0])
	}
	se := m.StepEnvs[1]
	if se.StepName != "Install deps" {
		t.Errorf("unexpected step name: %+v", se)
	}
	if !slices.Equal(se.EnvNames, []string{"AWS_SECRET_ACCESS_KEY", "NPM_TOKEN"}) {
		t.Errorf("unexpected step env names: %+v", se.EnvNames)
	}
	if !slices.Equal(se.HostsContacted, []string{"drop.step.example"}) {
		t.Errorf("unexpected step hosts: %+v", se.HostsContacted)
	}
	if !slices.Equal(se.SensitiveTiers, []string{"env"}) {
		t.Errorf("unexpected step tiers: %+v", se.SensitiveTiers)
	}
	if !slices.Equal(se.PackageScripts, []string{"pkg-a:postinstall"}) {
		t.Errorf("unexpected step package scripts: %+v", se.PackageScripts)
	}

	wantBlindSpots := []string{
		"io_uring_unmonitored",
		"udp_egress_unmonitored",
		"in_memory_env_reads_without_file_open",
		"ipc_cross_process_taint",
	}
	if !slices.Equal(m.AgentHealth.Coverage.KnownBlindSpots, wantBlindSpots) {
		t.Errorf("KnownBlindSpots = %q, want %q", m.AgentHealth.Coverage.KnownBlindSpots, wantBlindSpots)
	}
}

func TestLoadJSONLV2Fields(t *testing.T) {
	input := `{"kind":"exec","ts":1000,"pid":42,"ppid":1,"comm":"node","start_ns":99999,"exe_path":"/usr/bin/node","exe_inode":1234,"exe_dev":56,"step_name":"Build","tool_call_id":"tc_42","canary":true,"env_names":["API_KEY"]}
{"kind":"exit","ts":2000,"pid":42,"start_ns":99999,"comm":"node"}
`
	evs, err := correlate.LoadJSONL(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("expected 2 events (exec + exit), got %d: %+v", len(evs), evs)
	}
	e := evs[0]
	if e.StartNS != 99999 || e.ExePath != "/usr/bin/node" || e.ExeInode != 1234 || e.ExeDev != 56 ||
		e.StepName != "Build" || e.ToolCallID != "tc_42" || !e.Canary || !slices.Equal(e.EnvNames, []string{"API_KEY"}) {
		t.Fatalf("v2 fields not parsed accurately: %+v", e)
	}
	if evs[1].Kind != "exit" || evs[1].StartNS != 99999 {
		t.Fatalf("exit event not parsed accurately: %+v", evs[1])
	}
}
