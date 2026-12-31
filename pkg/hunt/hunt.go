// Package hunt searches local historical JSONL, gzipped JSONL, and encrypted
// .blenc event archives using correlate.Score without any external database.
package hunt

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/buildlens/buildlens/pkg/correlate"
	"github.com/buildlens/buildlens/pkg/runschema"
)

const (
	encMagic         = "BLENC1\n"
	encIterations    = 100000
	encMaxIterations = 10_000_000
	encSaltLen       = 16
	encNonceLen      = 12
	encKeyLen        = 32
	encHeaderLen     = len(encMagic) + 4 + encSaltLen + encNonceLen
)

// Query specifies optional case-insensitive filters and archive passphrase.
type Query struct {
	Package    string
	Host       string
	FileTier   string
	Rule       string
	Since      time.Time
	Passphrase string
}

// Hit represents one matching finding discovered in an archived event log.
type Hit struct {
	Source          string   `json:"source"`
	RunID           string   `json:"run_id,omitempty"`
	Repository      string   `json:"repository,omitempty"`
	Rule            string   `json:"rule"`
	Severity        string   `json:"severity"`
	Package         string   `json:"package"`
	DestHost        string   `json:"dest_host,omitempty"`
	FileTier        string   `json:"file_tier,omitempty"`
	Timestamp       string   `json:"timestamp,omitempty"`
	ExposedEnvNames []string `json:"exposed_env_names,omitempty"`
}

// Report summarizes files scanned, events scored, matching hits, and skips.
type Report struct {
	FilesScanned  int      `json:"files_scanned"`
	EventsScanned int      `json:"events_scanned"`
	Hits          []Hit    `json:"hits"`
	Skipped       []string `json:"skipped,omitempty"`
}

// EncryptBytes encrypts plaintext using AES-256-GCM with a pure-stdlib
// PBKDF2-HMAC-SHA256 key derived from passphrase and a random 16-byte salt.
func EncryptBytes(plaintext []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	header := make([]byte, encHeaderLen)
	copy(header, encMagic)
	binary.BigEndian.PutUint32(header[len(encMagic):len(encMagic)+4], encIterations)
	salt := header[len(encMagic)+4 : len(encMagic)+4+encSaltLen]
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := header[len(encMagic)+4+encSaltLen : encHeaderLen]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key := pbkdf2SHA256([]byte(passphrase), salt, encIterations, encKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := header[:len(encMagic)+4+encSaltLen]
	return gcm.Seal(header, nonce, plaintext, aad), nil
}

// DecryptBytes authenticates and decrypts a BLENC1 blob produced by EncryptBytes.
func DecryptBytes(ciphertext []byte, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	if len(ciphertext) < encHeaderLen+16 {
		return nil, errors.New("encrypted payload too short")
	}
	if string(ciphertext[:len(encMagic)]) != encMagic {
		return nil, errors.New("invalid encrypted header")
	}
	iters := int(binary.BigEndian.Uint32(ciphertext[len(encMagic) : len(encMagic)+4]))
	if iters < 1 || iters > encMaxIterations {
		return nil, fmt.Errorf("invalid key derivation iteration count: %d", iters)
	}
	salt := ciphertext[len(encMagic)+4 : len(encMagic)+4+encSaltLen]
	nonce := ciphertext[len(encMagic)+4+encSaltLen : encHeaderLen]
	aad := ciphertext[:len(encMagic)+4+encSaltLen]
	body := ciphertext[encHeaderLen:]

	key := pbkdf2SHA256([]byte(passphrase), salt, iters, encKeyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, body, aad)
	if err != nil {
		return nil, errors.New("decryption failed: wrong passphrase or corrupted archive")
	}
	return plaintext, nil
}

// EncryptFile reads srcPath, gzip-compresses it if not already gzipped,
// encrypts it with EncryptBytes, and writes dstPath with mode 0600.
func EncryptFile(srcPath, dstPath, passphrase string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	payload := raw
	if !strings.HasSuffix(strings.ToLower(srcPath), ".gz") && !isGzip(raw) {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(raw); err != nil {
			_ = gw.Close()
			return err
		}
		if err := gw.Close(); err != nil {
			return err
		}
		payload = buf.Bytes()
	}
	encrypted, err := EncryptBytes(payload, passphrase)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(dstPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(dstPath, encrypted, 0o600)
}

// Run walks paths for *.jsonl, *.jsonl.gz, and *.blenc archives, scores each
// archive with correlate.Score, and returns deterministic filtered hits.
func Run(paths []string, q Query) (Report, error) {
	files, skipped := collectFiles(paths)
	report := Report{
		Hits:    make([]Hit, 0),
		Skipped: skipped,
	}

	for _, path := range files {
		raw, err := readArchiveBytes(path, q.Passphrase)
		if err != nil {
			report.Skipped = append(report.Skipped, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		events, err := correlate.LoadJSONL(bytes.NewReader(raw))
		if err != nil {
			report.Skipped = append(report.Skipped, fmt.Sprintf("%s: parse jsonl: %v", path, err))
			continue
		}
		runID, repo := extractMeta(raw)

		report.FilesScanned++
		report.EventsScanned += len(events)

		manifest := correlate.Score(events)
		for _, f := range manifest.Findings {
			tsNano := findingTimestamp(events, f)
			var tsStr string
			var tsTime time.Time
			if tsNano > 0 {
				tsTime = time.Unix(0, tsNano).UTC()
				tsStr = tsTime.Format(time.RFC3339)
			}
			if !matchesQuery(q, f, tsTime) {
				continue
			}

			envSet := map[string]struct{}{}
			for _, n := range f.Context.EnvVars {
				envSet[n] = struct{}{}
			}
			for _, n := range findingSensitiveEnvs(events, f, tsNano) {
				envSet[n] = struct{}{}
			}
			envNames := correlate.SensitiveEnvNames(mapKeys(envSet))

			report.Hits = append(report.Hits, Hit{
				Source:          filepath.ToSlash(path),
				RunID:           runID,
				Repository:      repo,
				Rule:            f.Rule,
				Severity:        f.Severity,
				Package:         formatPackage(f.Aggregatable.Package),
				DestHost:        f.Aggregatable.DestHost,
				FileTier:        f.Aggregatable.FileTier,
				Timestamp:       tsStr,
				ExposedEnvNames: envNames,
			})
		}
	}

	slices.SortFunc(report.Hits, func(a, b Hit) int {
		if n := strings.Compare(a.Timestamp, b.Timestamp); n != 0 {
			return n
		}
		if n := strings.Compare(a.Rule, b.Rule); n != 0 {
			return n
		}
		if n := strings.Compare(a.Package, b.Package); n != 0 {
			return n
		}
		if n := strings.Compare(a.DestHost, b.DestHost); n != 0 {
			return n
		}
		return strings.Compare(a.Source, b.Source)
	})
	slices.Sort(report.Skipped)
	return report, nil
}

// RenderText formats a hunt Report as compact terminal output.
func RenderText(r Report) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Scanned %d file(s), %d event(s), %d hit(s)", r.FilesScanned, r.EventsScanned, len(r.Hits))
	if len(r.Skipped) > 0 {
		fmt.Fprintf(&sb, ", %d skipped", len(r.Skipped))
	}
	sb.WriteString(".\n")
	for _, h := range r.Hits {
		fmt.Fprintf(&sb, "- [%s] %s pkg=%s", strings.ToUpper(h.Severity), h.Rule, h.Package)
		if h.DestHost != "" {
			fmt.Fprintf(&sb, " host=%s", h.DestHost)
		}
		if h.FileTier != "" {
			fmt.Fprintf(&sb, " tier=%s", h.FileTier)
		}
		if h.Timestamp != "" {
			fmt.Fprintf(&sb, " ts=%s", h.Timestamp)
		}
		if len(h.ExposedEnvNames) > 0 {
			fmt.Fprintf(&sb, " env=%s", strings.Join(h.ExposedEnvNames, ","))
		}
		if h.RunID != "" {
			fmt.Fprintf(&sb, " run=%s", h.RunID)
		}
		if h.Repository != "" {
			fmt.Fprintf(&sb, " repo=%s", h.Repository)
		}
		fmt.Fprintf(&sb, " source=%s\n", h.Source)
	}
	for _, s := range r.Skipped {
		fmt.Fprintf(&sb, "skipped: %s\n", s)
	}
	return sb.String()
}

func collectFiles(paths []string) (files, skipped []string) {
	seen := map[string]struct{}{}
	addFile := func(p string) {
		p = filepath.Clean(p)
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		files = append(files, p)
	}

	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", root, err))
			continue
		}
		if !info.IsDir() {
			if isSupportedArchive(root) {
				addFile(root)
			} else {
				skipped = append(skipped, fmt.Sprintf("%s: unsupported extension", root))
			}
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				skipped = append(skipped, fmt.Sprintf("%s: %v", p, walkErr))
				return nil
			}
			if !d.IsDir() && isSupportedArchive(p) {
				addFile(p)
			}
			return nil
		})
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", root, err))
		}
	}

	slices.Sort(files)
	slices.Sort(skipped)
	return files, skipped
}

func isSupportedArchive(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".jsonl") ||
		strings.HasSuffix(lower, ".jsonl.gz") ||
		strings.HasSuffix(lower, ".blenc")
}

func readArchiveBytes(path, passphrase string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".blenc") {
		if passphrase == "" {
			return nil, errors.New("passphrase required for encrypted archive")
		}
		data, err = DecryptBytes(data, passphrase)
		if err != nil {
			return nil, err
		}
	}
	if strings.HasSuffix(lower, ".jsonl.gz") || isGzip(data) {
		return gunzipBytes(data)
	}
	return data, nil
}

func isGzip(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func gunzipBytes(b []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("gunzip: %w", err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		return nil, fmt.Errorf("gunzip read: %w", err)
	}
	return out, nil
}

func extractMeta(raw []byte) (runID, repo string) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var rec map[string]any
		if err := dec.Decode(&rec); err != nil {
			break
		}
		if runID == "" {
			if s, ok := rec["run_id"].(string); ok && s != "" {
				runID = s
			}
		}
		if repo == "" {
			if s, ok := rec["repository"].(string); ok && s != "" {
				repo = s
			}
		}
		if runID != "" && repo != "" {
			break
		}
	}
	return runID, repo
}

func findingSensitiveEnvs(events []runschema.Event, f runschema.Finding, tsNano int64) []string {
	var bestTS int64
	var names []string
	for _, e := range events {
		if e.Kind != "exec" || e.PID != f.Context.PID {
			continue
		}
		if f.Context.StartNS != 0 && e.StartNS != 0 && e.StartNS != f.Context.StartNS {
			continue
		}
		if tsNano > 0 && e.TS > tsNano {
			continue
		}
		if e.TS >= bestTS {
			bestTS = e.TS
			names = e.EnvNames
		}
	}
	return names
}

func findingTimestamp(events []runschema.Event, f runschema.Finding) int64 {
	var bestExact int64
	var bestPID int64
	var latest int64
	for _, e := range events {
		if e.TS > latest {
			latest = e.TS
		}
		if e.PID != f.Context.PID {
			continue
		}
		if e.TS > 0 && (bestPID == 0 || e.TS < bestPID) {
			bestPID = e.TS
		}
		if (f.Context.Dest != "" && e.Dest == f.Context.Dest) ||
			(f.Context.Path != "" && e.Path == f.Context.Path) {
			if e.TS > 0 && (bestExact == 0 || e.TS < bestExact) {
				bestExact = e.TS
			}
		}
	}
	if bestExact > 0 {
		return bestExact
	}
	if bestPID > 0 {
		return bestPID
	}
	return latest
}

func matchesQuery(q Query, f runschema.Finding, ts time.Time) bool {
	if !q.Since.IsZero() {
		if ts.IsZero() || ts.Before(q.Since) {
			return false
		}
	}
	if q.Rule != "" && !strings.EqualFold(f.Rule, strings.TrimSpace(q.Rule)) {
		return false
	}
	if q.FileTier != "" && !strings.EqualFold(f.Aggregatable.FileTier, strings.TrimSpace(q.FileTier)) {
		return false
	}
	if q.Host != "" && !strings.Contains(strings.ToLower(f.Aggregatable.DestHost), strings.ToLower(strings.TrimSpace(q.Host))) {
		return false
	}
	if q.Package != "" {
		want := strings.ToLower(strings.TrimSpace(q.Package))
		full := strings.ToLower(formatPackage(f.Aggregatable.Package))
		name := strings.ToLower(f.Aggregatable.Package.Name)
		if !strings.Contains(full, want) && !strings.Contains(name, want) {
			return false
		}
	}
	return true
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

func mapKeys(m map[string]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// pbkdf2SHA256 implements PBKDF2 (RFC 8018) with HMAC-SHA256 using stdlib only.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		mac.Write(buf[:])
		dk = mac.Sum(dk)
		copy(u, dk[len(dk)-hashLen:])
		copy(t, u)

		for n := 2; n <= iter; n++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for i := range t {
				t[i] ^= u[i]
			}
		}
		copy(dk[len(dk)-hashLen:], t)
	}
	return dk[:keyLen]
}
