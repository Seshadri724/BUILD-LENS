// Package receipt emits unsigned in-toto v1 Evidence Receipts describing
// BuildLens runtime observations and explicit monitoring blind spots.
// Wrap the resulting JSON with keyless Sigstore/cosign in CI when signing.
package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/buildlens/buildlens/pkg/runschema"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://buildlens.io/evidence-receipt/v2"
)

var defaultKnownBlindSpots = []string{
	"io_uring_unmonitored",
	"udp_egress_unmonitored",
	"in_memory_env_reads_without_file_open",
	"ipc_cross_process_taint",
}

// Subject identifies one artifact covered by the in-toto statement.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Metadata supplies CI context recorded in the receipt predicate.
type Metadata struct {
	Repository          string
	CommitSHA           string
	RunID               string
	EnforcementBypassed bool
	GeneratedAt         time.Time
}

// Predicate captures BuildLens v2 runtime evidence and coverage limits.
type Predicate struct {
	RulesetVersion         string             `json:"ruleset_version"`
	SchemaVersion          string             `json:"schema_version"`
	GeneratedAt            string             `json:"generated_at"`
	Repository             string             `json:"repository,omitempty"`
	CommitSHA              string             `json:"commit_sha,omitempty"`
	RunID                  string             `json:"run_id,omitempty"`
	Status                 string             `json:"status"`
	Degraded               bool               `json:"degraded"`
	DegradedReasons        []string           `json:"degraded_reasons,omitempty"`
	HeartbeatVerified      bool               `json:"heartbeat_verified"`
	EventsObserved         uint64             `json:"events_observed"`
	EventsDropped          uint64             `json:"events_dropped"`
	ObservedSensitiveOpens int                `json:"observed_sensitive_opens"`
	FindingsCount          int                `json:"findings_count"`
	CriticalCount          int                `json:"critical_count"`
	HighCount              int                `json:"high_count"`
	SensitiveTiersObserved []string           `json:"sensitive_tiers_observed,omitempty"`
	HostsObserved          []string           `json:"hosts_observed,omitempty"`
	PackagesFlagged        []string           `json:"packages_flagged,omitempty"`
	EnforcementBypassed    bool               `json:"enforcement_bypassed"`
	Coverage               runschema.Coverage `json:"coverage"`
	KnownBlindSpots        []string           `json:"known_blind_spots"`
}

// Receipt is an in-toto Statement v1 wrapping a BuildLens evidence predicate.
type Receipt struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// Build constructs an honest in-toto v1 Evidence Receipt from a Manifest and
// optional subject artifact paths whose SHA-256 digests are computed locally.
func Build(m runschema.Manifest, subjectPaths []string, meta Metadata) (Receipt, error) {
	subjects, err := hashSubjects(subjectPaths)
	if err != nil {
		return Receipt{}, err
	}

	genTime := meta.GeneratedAt
	if genTime.IsZero() {
		genTime = time.Now().UTC()
	} else {
		genTime = genTime.UTC()
	}

	rulesetVer := m.RulesetVersion
	if rulesetVer == "" {
		rulesetVer = runschema.RulesetVersion
	}
	schemaVer := m.SchemaVersion
	if schemaVer == "" {
		schemaVer = runschema.SchemaVersion
	}

	eventsDropped := max(m.AgentHealth.EventsDropped, m.AgentHealth.Coverage.EventsDropped)
	degraded := m.AgentHealth.Degraded || m.Status == "degraded" || eventsDropped > 0

	status := m.Status
	if status == "" {
		switch {
		case degraded:
			status = "degraded"
		case len(m.Findings) > 0:
			status = "findings"
		default:
			status = "clean"
		}
	}

	degradedReasons := collectReasons(m.AgentHealth.DegradedReason, m.AgentHealth.DegradedReasons)

	eventsObserved := m.AgentHealth.EventsSeen
	if eventsObserved == 0 && m.EventCount > 0 {
		eventsObserved = uint64(m.EventCount)
	}

	tiersSet := map[string]struct{}{}
	hostsSet := map[string]struct{}{}
	flaggedPkgsSet := map[string]struct{}{}
	sensitiveOpenPaths := map[string]struct{}{}
	sensitiveOpenFallback := map[string]struct{}{}

	criticalCount := 0
	highCount := 0
	for _, f := range m.Findings {
		switch strings.ToLower(f.Severity) {
		case "critical":
			criticalCount++
		case "high":
			highCount++
		}
		if t := strings.TrimSpace(f.Aggregatable.FileTier); t != "" {
			tiersSet[t] = struct{}{}
			if p := strings.TrimSpace(f.Context.Path); p != "" {
				sensitiveOpenPaths[p] = struct{}{}
			} else {
				sensitiveOpenFallback["finding:"+formatPackage(f.Aggregatable.Package)+":"+t] = struct{}{}
			}
		} else if p := strings.TrimSpace(f.Context.Path); p != "" {
			sensitiveOpenPaths[p] = struct{}{}
		}
		if h := strings.ToLower(strings.TrimSpace(f.Aggregatable.DestHost)); h != "" {
			hostsSet[h] = struct{}{}
		}
		flaggedPkgsSet[formatPackage(f.Aggregatable.Package)] = struct{}{}
	}

	for _, a := range m.Agents {
		for _, sf := range a.SecretFiles {
			if sf = strings.TrimSpace(sf); sf != "" {
				sensitiveOpenPaths[sf] = struct{}{}
			}
		}
		for _, h := range a.Hosts {
			if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
				hostsSet[h] = struct{}{}
			}
		}
	}

	if m.Digest != nil {
		for _, e := range m.Digest.Entries {
			pkgLabel := formatPackage(e.Package)
			for _, t := range e.FileTiers {
				if t = strings.TrimSpace(t); t != "" {
					tiersSet[t] = struct{}{}
					sensitiveOpenFallback["digest:"+pkgLabel+":"+t] = struct{}{}
				}
			}
			for _, h := range e.DestHosts {
				if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
					hostsSet[h] = struct{}{}
				}
			}
		}
	}

	for _, s := range m.StepEnvs {
		for _, t := range s.SensitiveTiers {
			if t = strings.TrimSpace(t); t != "" {
				tiersSet[t] = struct{}{}
				sensitiveOpenFallback["step:"+s.StepName+":"+t] = struct{}{}
			}
		}
		for _, h := range s.HostsContacted {
			if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
				hostsSet[h] = struct{}{}
			}
		}
	}

	observedSensitiveOpens := len(sensitiveOpenPaths)
	if observedSensitiveOpens == 0 {
		observedSensitiveOpens = len(sensitiveOpenFallback)
	}

	blindSpots := slices.Clone(m.AgentHealth.Coverage.KnownBlindSpots)
	blindSpots = normalizeUnique(blindSpots)
	if len(blindSpots) == 0 {
		blindSpots = slices.Clone(defaultKnownBlindSpots)
	}

	cov := m.AgentHealth.Coverage
	cov.EventsDropped = eventsDropped
	cov.KnownBlindSpots = slices.Clone(blindSpots)
	if cov.ProbesAttached != nil {
		cov.ProbesAttached = normalizeUnique(cov.ProbesAttached)
	}
	if cov.MapOverflows != nil {
		copied := make(map[string]uint64, len(cov.MapOverflows))
		for k, v := range cov.MapOverflows {
			copied[k] = v
		}
		cov.MapOverflows = copied
	}

	return Receipt{
		Type:          StatementType,
		Subject:       subjects,
		PredicateType: PredicateType,
		Predicate: Predicate{
			RulesetVersion:         rulesetVer,
			SchemaVersion:          schemaVer,
			GeneratedAt:            genTime.Format(time.RFC3339),
			Repository:             meta.Repository,
			CommitSHA:              meta.CommitSHA,
			RunID:                  meta.RunID,
			Status:                 status,
			Degraded:               degraded,
			DegradedReasons:        degradedReasons,
			HeartbeatVerified:      m.AgentHealth.HeartbeatVerified,
			EventsObserved:         eventsObserved,
			EventsDropped:          eventsDropped,
			ObservedSensitiveOpens: observedSensitiveOpens,
			FindingsCount:          len(m.Findings),
			CriticalCount:          criticalCount,
			HighCount:              highCount,
			SensitiveTiersObserved: sortedKeys(tiersSet),
			HostsObserved:          sortedKeys(hostsSet),
			PackagesFlagged:        sortedKeys(flaggedPkgsSet),
			EnforcementBypassed:    meta.EnforcementBypassed,
			Coverage:               cov,
			KnownBlindSpots:        blindSpots,
		},
	}, nil
}

// WriteFile writes a Receipt as indented JSON with owner-only permissions.
func WriteFile(path string, r Receipt) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func hashSubjects(paths []string) ([]Subject, error) {
	subjects := make([]Subject, 0, len(paths))
	seen := map[string]struct{}{}
	cleanPaths := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		cleanPaths = append(cleanPaths, p)
	}
	slices.Sort(cleanPaths)

	for _, p := range cleanPaths {
		sum, err := sha256File(p)
		if err != nil {
			return nil, fmt.Errorf("hash subject %s: %w", p, err)
		}
		subjects = append(subjects, Subject{
			Name:   filepath.Base(p),
			Digest: map[string]string{"sha256": sum},
		})
	}
	return subjects, nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func collectReasons(single string, many []string) []string {
	var all []string
	if single = strings.TrimSpace(single); single != "" {
		all = append(all, single)
	}
	all = append(all, many...)
	return normalizeUnique(all)
}

func normalizeUnique(items []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if _, ok := seen[it]; ok {
			continue
		}
		seen[it] = struct{}{}
		out = append(out, it)
	}
	slices.Sort(out)
	return out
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
