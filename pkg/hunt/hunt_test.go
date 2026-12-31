package hunt

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPBKDF2SHA256RFCVector(t *testing.T) {
	// RFC 7914 / standard PBKDF2-HMAC-SHA256 test vector:
	// password="password", salt="salt", c=1, dkLen=32
	got := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	want := "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if hex.EncodeToString(got) != want {
		t.Fatalf("pbkdf2 c=1 = %x, want %s", got, want)
	}
	// c=2
	got2 := pbkdf2SHA256([]byte("password"), []byte("salt"), 2, 32)
	want2 := "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
	if hex.EncodeToString(got2) != want2 {
		t.Fatalf("pbkdf2 c=2 = %x, want %s", got2, want2)
	}
}

func TestEncryptDecryptBytes(t *testing.T) {
	plain := []byte(`{"kind":"open","path":"/repo/.env"}` + "\n")
	ct, err := EncryptBytes(plain, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("EncryptBytes failed: %v", err)
	}
	if !bytes.HasPrefix(ct, []byte(encMagic)) {
		t.Fatalf("missing BLENC1 magic header")
	}
	if bytes.Contains(ct, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := DecryptBytes(ct, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("DecryptBytes failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: %q != %q", got, plain)
	}
	if _, err := DecryptBytes(ct, "wrong-passphrase"); err == nil {
		t.Fatal("expected failure on wrong passphrase")
	}
	// Flip one ciphertext byte to verify GCM authentication.
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptBytes(tampered, "correct-horse-battery-staple"); err == nil {
		t.Fatal("expected failure on tampered ciphertext")
	}
	if _, err := EncryptBytes(plain, ""); err == nil {
		t.Fatal("expected error on empty passphrase")
	}
	if _, err := DecryptBytes(ct, ""); err == nil {
		t.Fatal("expected error on empty passphrase")
	}
}

func TestRunAcrossJSONLGzipAndEncryptedArchives(t *testing.T) {
	dir := t.TempDir()
	tsOld := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC).UnixNano()
	tsNew := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixNano()

	// 1. Plain JSONL: tainted egress from evil-pkg.
	plainEvents := strings.Join([]string{
		`{"kind":"meta","run_id":"run-1","repository":"org/alpha"}`,
		`{"kind":"exec","ts":` + intStr(tsOld) + `,"pid":100,"ppid":1,"comm":"node","cwd":"/work/node_modules/evil-pkg","cmdline":"node postinstall.js","env_names":["AWS_SECRET_ACCESS_KEY","NODE_ENV","DEPLOY_TOKEN"]}`,
		`{"kind":"open","ts":` + intStr(tsOld+1_000_000) + `,"pid":100,"ppid":1,"comm":"node","path":"/work/.env"}`,
		`{"kind":"dns","ts":` + intStr(tsOld+2_000_000) + `,"dest":"198.51.100.10","host":"evil.example"}`,
		`{"kind":"connect","ts":` + intStr(tsOld+3_000_000) + `,"pid":100,"ppid":1,"comm":"node","dest":"198.51.100.10:443"}`,
	}, "\n") + "\n"
	jsonlPath := filepath.Join(dir, "run1.jsonl")
	if err := os.WriteFile(jsonlPath, []byte(plainEvents), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Gzipped JSONL: env exfil from sneaky-pkg (newer timestamp).
	gzEvents := strings.Join([]string{
		`{"kind":"meta","run_id":"run-2","repository":"org/beta"}`,
		`{"kind":"exec","ts":` + intStr(tsNew) + `,"pid":200,"ppid":1,"comm":"node","cwd":"/work/node_modules/sneaky-pkg","cmdline":"node install.js","env_names":["NPM_TOKEN","USER"]}`,
		`{"kind":"dns","ts":` + intStr(tsNew+1_000_000) + `,"dest":"203.0.113.5","host":"drop.bad.example"}`,
		`{"kind":"connect","ts":` + intStr(tsNew+2_000_000) + `,"pid":200,"ppid":1,"comm":"node","dest":"203.0.113.5:443"}`,
	}, "\n") + "\n"
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(gzEvents))
	_ = gw.Close()
	gzPath := filepath.Join(dir, "run2.jsonl.gz")
	if err := os.WriteFile(gzPath, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Encrypted .blenc created via EncryptFile.
	encPath := filepath.Join(dir, "run3.blenc")
	pass := "hunt-secret-pass"
	if err := EncryptFile(jsonlPath, encPath, pass); err != nil {
		t.Fatalf("EncryptFile failed: %v", err)
	}

	// Hunt with matching passphrase across entire directory.
	r, err := Run([]string{dir}, Query{Passphrase: pass})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if r.FilesScanned != 3 {
		t.Fatalf("FilesScanned = %d, want 3 (skipped: %v)", r.FilesScanned, r.Skipped)
	}
	if len(r.Hits) != 3 {
		t.Fatalf("Hits = %d, want 3: %+v", len(r.Hits), r.Hits)
	}
	if strings.Join(r.Hits[0].ExposedEnvNames, ",") != "AWS_SECRET_ACCESS_KEY,DEPLOY_TOKEN" {
		t.Fatalf("expected filtered exposed env names, got %v", r.Hits[0].ExposedEnvNames)
	}
	if r.Hits[0].RunID != "run-1" || r.Hits[0].Repository != "org/alpha" {
		t.Fatalf("expected extracted metadata, got %+v", r.Hits[0])
	}

	// Filter by host + since.
	filtered, err := Run([]string{dir}, Query{
		Host:       "drop.bad.example",
		Rule:       "ENV_EXFIL",
		Since:      time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		Passphrase: pass,
	})
	if err != nil {
		t.Fatalf("filtered Run failed: %v", err)
	}
	if len(filtered.Hits) != 1 || filtered.Hits[0].Package != "npm:sneaky-pkg" {
		t.Fatalf("unexpected filtered hits: %+v", filtered.Hits)
	}
	if strings.Join(filtered.Hits[0].ExposedEnvNames, ",") != "NPM_TOKEN" {
		t.Fatalf("unexpected env names on ENV_EXFIL hit: %v", filtered.Hits[0].ExposedEnvNames)
	}

	// Filter by package + file tier.
	tierFiltered, err := Run([]string{jsonlPath}, Query{
		Package:  "evil-pkg",
		FileTier: "env",
	})
	if err != nil {
		t.Fatalf("tier filtered Run failed: %v", err)
	}
	if len(tierFiltered.Hits) != 1 || tierFiltered.Hits[0].FileTier != "env" {
		t.Fatalf("unexpected tier filtered hits: %+v", tierFiltered.Hits)
	}

	// Wrong passphrase skips .blenc cleanly while still scanning unencrypted files.
	badPass, err := Run([]string{dir}, Query{Passphrase: "nope"})
	if err != nil {
		t.Fatalf("bad pass Run failed: %v", err)
	}
	if badPass.FilesScanned != 2 || len(badPass.Skipped) != 1 {
		t.Fatalf("expected 2 scanned and 1 skipped, got %+v", badPass)
	}

	text := RenderText(filtered)
	if !strings.Contains(text, "Scanned 3 file(s)") || !strings.Contains(text, "ENV_EXFIL") || !strings.Contains(text, "NPM_TOKEN") {
		t.Fatalf("unexpected RenderText output:\n%s", text)
	}
}

func intStr(v int64) string {
	b := make([]byte, 0, 24)
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		b = append(b, byte('0'+v%10))
		v /= 10
	}
	if neg {
		b = append(b, '-')
	}
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
