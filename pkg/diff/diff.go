// Package diff compares normalized runtime BehaviorDigest snapshots across
// base and head revisions without exposing repo-identifying paths or argv.
package diff

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/buildlens/buildlens/pkg/runschema"
)

const (
	KindNewPackage         = "new_package"
	KindNewHost            = "new_host"
	KindNewFileTier        = "new_file_tier"
	KindNewSubprocess      = "new_subprocess"
	KindByteBucketIncrease = "byte_bucket_increase"
)

// Change describes one behavioral expansion between base and head digests.
type Change struct {
	Package string `json:"package"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
}

// Report is the deterministic result of comparing two BehaviorDigests.
type Report struct {
	HasChanges bool     `json:"has_changes"`
	Changes    []Change `json:"changes"`
}

type mergedEntry struct {
	pkg             runschema.PackageID
	label           string
	lifecycle       string
	hasHook         bool
	fileTiers       map[string]struct{}
	destHosts       map[string]struct{}
	subprocessComms map[string]struct{}
	byteBucket      string
	byteRank        int
	connects        int
}

// Compare computes a deterministic sorted behavioral diff from base to head.
// Unchanged packages and inert new packages (no hooks, network, sensitive file
// tiers, or subprocesses) are ignored.
func Compare(base, head runschema.BehaviorDigest) Report {
	baseMap := mergeEntries(base.Entries)
	headMap := mergeEntries(head.Entries)

	changes := make([]Change, 0)
	for key, h := range headMap {
		b, existed := baseMap[key]
		if !existed {
			if !isNotableNewEntry(h) {
				continue
			}
			changes = append(changes, Change{
				Package: h.label,
				Kind:    KindNewPackage,
				Detail:  describeNewEntry(h),
			})
			continue
		}

		for _, host := range sortedSetDiff(h.destHosts, b.destHosts) {
			changes = append(changes, Change{
				Package: h.label,
				Kind:    KindNewHost,
				Detail:  host,
			})
		}
		for _, tier := range sortedSetDiff(h.fileTiers, b.fileTiers) {
			changes = append(changes, Change{
				Package: h.label,
				Kind:    KindNewFileTier,
				Detail:  tier,
			})
		}
		for _, comm := range sortedSetDiff(h.subprocessComms, b.subprocessComms) {
			changes = append(changes, Change{
				Package: h.label,
				Kind:    KindNewSubprocess,
				Detail:  comm,
			})
		}
		if h.byteRank > b.byteRank {
			changes = append(changes, Change{
				Package: h.label,
				Kind:    KindByteBucketIncrease,
				Detail:  fmt.Sprintf("%s -> %s", bucketLabel(b.byteBucket), bucketLabel(h.byteBucket)),
			})
		}
	}

	slices.SortFunc(changes, func(a, b Change) int {
		if n := strings.Compare(a.Package, b.Package); n != 0 {
			return n
		}
		if n := strings.Compare(a.Kind, b.Kind); n != 0 {
			return n
		}
		return strings.Compare(a.Detail, b.Detail)
	})

	return Report{
		HasChanges: len(changes) > 0,
		Changes:    changes,
	}
}

// RenderMarkdown formats a diff Report as Markdown for PR comments or step
// summaries. It returns an empty string when there are no behavioral changes.
func RenderMarkdown(r Report) string {
	if !r.HasChanges || len(r.Changes) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("### Dependency Behavior Diff\n\n")
	sb.WriteString("| Package | Change | Detail |\n")
	sb.WriteString("| --- | --- | --- |\n")
	for _, c := range r.Changes {
		fmt.Fprintf(&sb, "| `%s` | `%s` | %s |\n",
			sanitizeCell(c.Package),
			sanitizeCell(c.Kind),
			sanitizeCell(c.Detail))
	}
	return sb.String()
}

// LoadDigestFile reads and parses a BehaviorDigest JSON file.
func LoadDigestFile(path string) (runschema.BehaviorDigest, error) {
	var d runschema.BehaviorDigest
	raw, err := os.ReadFile(path)
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, fmt.Errorf("decode behavior digest %s: %w", path, err)
	}
	return d, nil
}

// WriteDigestFile serializes a BehaviorDigest as deterministic indented JSON
// with owner-only file permissions.
func WriteDigestFile(path string, d runschema.BehaviorDigest) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func mergeEntries(entries []runschema.BehaviorEntry) map[string]*mergedEntry {
	out := make(map[string]*mergedEntry, len(entries))
	for _, e := range entries {
		key := packageKey(e.Package)
		m, ok := out[key]
		if !ok {
			m = &mergedEntry{
				pkg:             e.Package,
				label:           packageLabel(e.Package),
				fileTiers:       map[string]struct{}{},
				destHosts:       map[string]struct{}{},
				subprocessComms: map[string]struct{}{},
				byteBucket:      "0",
			}
			out[key] = m
		}
		if e.Lifecycle != "" && (m.lifecycle == "" || isHookLifecycle(e.Lifecycle)) {
			m.lifecycle = e.Lifecycle
		}
		if isHookLifecycle(e.Lifecycle) {
			m.hasHook = true
		}
		for _, t := range e.FileTiers {
			if t = strings.TrimSpace(t); t != "" {
				m.fileTiers[t] = struct{}{}
			}
		}
		for _, h := range e.DestHosts {
			if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
				m.destHosts[h] = struct{}{}
			}
		}
		for _, c := range e.SubprocessComms {
			if c = strings.TrimSpace(c); c != "" {
				m.subprocessComms[c] = struct{}{}
			}
		}
		if rank := byteBucketRank(e.ByteBucket); rank > m.byteRank {
			m.byteRank = rank
			m.byteBucket = bucketLabel(e.ByteBucket)
		}
		m.connects += e.Connects
	}
	return out
}

func packageKey(p runschema.PackageID) string {
	name := strings.ToLower(strings.TrimSpace(p.Name))
	if name == "" {
		name = "unknown"
	}
	eco := strings.ToLower(strings.TrimSpace(p.Ecosystem))
	if eco == "" {
		return name
	}
	return eco + ":" + name
}

func packageLabel(p runschema.PackageID) string {
	return packageKey(p)
}

func isHookLifecycle(lifecycle string) bool {
	switch strings.ToLower(strings.TrimSpace(lifecycle)) {
	case "preinstall", "install", "postinstall":
		return true
	default:
		return false
	}
}

func isNotableNewEntry(m *mergedEntry) bool {
	return m.hasHook ||
		len(m.destHosts) > 0 ||
		m.connects > 0 ||
		len(m.fileTiers) > 0 ||
		len(m.subprocessComms) > 0 ||
		m.byteRank > 0
}

func describeNewEntry(m *mergedEntry) string {
	var parts []string
	if m.lifecycle != "" {
		parts = append(parts, "lifecycle="+m.lifecycle)
	}
	if hosts := sortedKeys(m.destHosts); len(hosts) > 0 {
		parts = append(parts, "hosts="+strings.Join(hosts, ","))
	} else if m.connects > 0 {
		parts = append(parts, fmt.Sprintf("connects=%d", m.connects))
	}
	if tiers := sortedKeys(m.fileTiers); len(tiers) > 0 {
		parts = append(parts, "tiers="+strings.Join(tiers, ","))
	}
	if comms := sortedKeys(m.subprocessComms); len(comms) > 0 {
		parts = append(parts, "subprocesses="+strings.Join(comms, ","))
	}
	if m.byteRank > 0 {
		parts = append(parts, "bytes="+bucketLabel(m.byteBucket))
	}
	if len(parts) == 0 {
		return "observed"
	}
	return strings.Join(parts, "; ")
}

func byteBucketRank(bucket string) int {
	switch strings.ToUpper(strings.TrimSpace(bucket)) {
	case "", "0":
		return 0
	case "1-1KB":
		return 1
	case "1KB-10KB":
		return 2
	case "10KB-100KB":
		return 3
	case "100KB-1MB":
		return 4
	case ">1MB":
		return 5
	default:
		return 0
	}
}

func bucketLabel(bucket string) string {
	b := strings.TrimSpace(bucket)
	if b == "" {
		return "0"
	}
	return b
}

func sortedSetDiff(head, base map[string]struct{}) []string {
	var diff []string
	for k := range head {
		if _, ok := base[k]; !ok {
			diff = append(diff, k)
		}
	}
	slices.SortFunc(diff, cmp.Compare)
	return diff
}

func sortedKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func sanitizeCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}
