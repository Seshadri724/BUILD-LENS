package diff

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildlens/buildlens/pkg/runschema"
)

func TestCompareCleanAndInertSilent(t *testing.T) {
	base := runschema.BehaviorDigest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Entries: []runschema.BehaviorEntry{
			{
				Package:    runschema.PackageID{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
				Lifecycle:  "runtime",
				ByteBucket: "0",
			},
			{
				Package:    runschema.PackageID{Ecosystem: "npm", Name: "esbuild", Version: "0.20.0"},
				Lifecycle:  "postinstall",
				DestHosts:  []string{"registry.npmjs.org"},
				ByteBucket: "1KB-10KB",
				Connects:   1,
			},
		},
	}
	head := runschema.BehaviorDigest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Entries: []runschema.BehaviorEntry{
			// Version bump only, same clean behavior.
			{
				Package:    runschema.PackageID{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
				Lifecycle:  "runtime",
				ByteBucket: "0",
			},
			// Same host and byte bucket.
			{
				Package:    runschema.PackageID{Ecosystem: "npm", Name: "esbuild", Version: "0.20.2"},
				Lifecycle:  "postinstall",
				DestHosts:  []string{"registry.npmjs.org"},
				ByteBucket: "1KB-10KB",
				Connects:   2,
			},
			// Brand new inert package with no hooks, network, file tiers, or subprocesses.
			{
				Package:    runschema.PackageID{Ecosystem: "npm", Name: "left-pad", Version: "1.0.0"},
				Lifecycle:  "runtime",
				ByteBucket: "0",
			},
		},
	}

	r := Compare(base, head)
	if r.HasChanges {
		t.Fatalf("expected no changes, got %+v", r.Changes)
	}
	if len(r.Changes) != 0 {
		t.Fatalf("expected empty changes slice, got %+v", r.Changes)
	}
	if md := RenderMarkdown(r); md != "" {
		t.Fatalf("expected empty markdown on clean diff, got %q", md)
	}
}

func TestCompareDetectsAllChangeKindsAndSortsDeterministically(t *testing.T) {
	base := runschema.BehaviorDigest{
		Entries: []runschema.BehaviorEntry{
			{
				Package:         runschema.PackageID{Ecosystem: "npm", Name: "alpha", Version: "1.0.0"},
				Lifecycle:       "postinstall",
				DestHosts:       []string{"registry.npmjs.org"},
				FileTiers:       []string{"package_token"},
				SubprocessComms: []string{"node"},
				ByteBucket:      "1-1KB",
				Connects:        1,
			},
		},
	}
	head := runschema.BehaviorDigest{
		Entries: []runschema.BehaviorEntry{
			{
				Package:         runschema.PackageID{Ecosystem: "npm", Name: "alpha", Version: "1.0.1"},
				Lifecycle:       "postinstall",
				DestHosts:       []string{"registry.npmjs.org", "collector.example"},
				FileTiers:       []string{"package_token", "env"},
				SubprocessComms: []string{"node", "curl"},
				ByteBucket:      "10KB-100KB",
				Connects:        2,
			},
			{
				Package:   runschema.PackageID{Ecosystem: "npm", Name: "beta", Version: "2.0.0"},
				Lifecycle: "postinstall",
				DestHosts: []string{"evil.example"},
				FileTiers: []string{"ssh_key"},
				Connects:  1,
			},
		},
	}

	r1 := Compare(base, head)
	// Reverse entry order to verify determinism.
	headRev := runschema.BehaviorDigest{Entries: []runschema.BehaviorEntry{head.Entries[1], head.Entries[0]}}
	r2 := Compare(base, headRev)

	if !r1.HasChanges {
		t.Fatal("expected changes to be detected")
	}
	if len(r1.Changes) != 5 {
		t.Fatalf("expected 5 changes, got %d: %+v", len(r1.Changes), r1.Changes)
	}
	if len(r1.Changes) != len(r2.Changes) {
		t.Fatalf("non-deterministic change counts: %d vs %d", len(r1.Changes), len(r2.Changes))
	}
	for i := range r1.Changes {
		if r1.Changes[i] != r2.Changes[i] {
			t.Fatalf("order mismatch at %d: %+v vs %+v", i, r1.Changes[i], r2.Changes[i])
		}
	}

	want := []Change{
		{Package: "npm:alpha", Kind: KindByteBucketIncrease, Detail: "1-1KB -> 10KB-100KB"},
		{Package: "npm:alpha", Kind: KindNewFileTier, Detail: "env"},
		{Package: "npm:alpha", Kind: KindNewHost, Detail: "collector.example"},
		{Package: "npm:alpha", Kind: KindNewSubprocess, Detail: "curl"},
		{Package: "npm:beta", Kind: KindNewPackage, Detail: "lifecycle=postinstall; hosts=evil.example; tiers=ssh_key"},
	}
	for i := range want {
		if r1.Changes[i] != want[i] {
			t.Errorf("change[%d] = %+v, want %+v", i, r1.Changes[i], want[i])
		}
	}

	md := RenderMarkdown(r1)
	if !strings.Contains(md, "npm:alpha") || !strings.Contains(md, "collector.example") || !strings.Contains(md, "new_package") {
		t.Fatalf("markdown missing expected details:\n%s", md)
	}
}

func TestCompareNewPackageConnectsAndMergesDuplicates(t *testing.T) {
	base := runschema.BehaviorDigest{}
	head := runschema.BehaviorDigest{
		Entries: []runschema.BehaviorEntry{
			{
				Package:    runschema.PackageID{Ecosystem: "pypi", Name: "evilpkg"},
				Lifecycle:  "install",
				ByteBucket: "0",
			},
			{
				Package:    runschema.PackageID{Ecosystem: "pypi", Name: "evilpkg"},
				ByteBucket: "100KB-1MB",
				Connects:   3,
			},
		},
	}

	r := Compare(base, head)
	if !r.HasChanges || len(r.Changes) != 1 {
		t.Fatalf("expected 1 merged new_package change, got %+v", r)
	}
	c := r.Changes[0]
	if c.Kind != KindNewPackage || c.Package != "pypi:evilpkg" {
		t.Fatalf("unexpected change: %+v", c)
	}
	if !strings.Contains(c.Detail, "connects=3") || !strings.Contains(c.Detail, "bytes=100KB-1MB") {
		t.Fatalf("unexpected detail: %q", c.Detail)
	}
}

func TestDigestFileRoundTripAndErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "digest.json")
	in := runschema.BehaviorDigest{
		SchemaVersion:  runschema.SchemaVersion,
		RulesetVersion: runschema.RulesetVersion,
		Entries: []runschema.BehaviorEntry{
			{
				Package:    runschema.PackageID{Ecosystem: "npm", Name: "pkg", Version: "1.0.0"},
				DestHosts:  []string{"registry.npmjs.org"},
				ByteBucket: "1-1KB",
				Connects:   1,
			},
		},
	}
	if err := WriteDigestFile(path, in); err != nil {
		t.Fatalf("WriteDigestFile failed: %v", err)
	}
	got, err := LoadDigestFile(path)
	if err != nil {
		t.Fatalf("LoadDigestFile failed: %v", err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Package.Name != "pkg" || got.Entries[0].ByteBucket != "1-1KB" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if _, err := LoadDigestFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestRenderMarkdownSanitizesCells(t *testing.T) {
	r := Report{
		HasChanges: true,
		Changes: []Change{
			{Package: "npm:bad`pkg", Kind: KindNewHost, Detail: "a|b\nc"},
		},
	}
	md := RenderMarkdown(r)
	if strings.Contains(md, "bad`pkg") || strings.Contains(md, "a|b\nc") {
		t.Fatalf("markdown was not sanitized:\n%s", md)
	}
	if !strings.Contains(md, "a\\|b c") {
		t.Fatalf("expected escaped pipe and collapsed newline:\n%s", md)
	}
}
