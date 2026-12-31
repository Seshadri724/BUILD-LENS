package attribution_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/buildlens/buildlens/pkg/attribution"
)

func TestPnpmStoreAndLockfileAttribution(t *testing.T) {
	dir := t.TempDir()
	pnpmLock := filepath.Join(dir, "pnpm-lock.yaml")
	content := `lockfileVersion: '9.0'
packages:
  evil-pnpm-pkg@2.1.0:
    resolution: {integrity: sha512-pnpmhash==}
  '@acme/helper@1.0.4':
    resolution: {integrity: sha512-acmehash==}
`
	if err := os.WriteFile(pnpmLock, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	attr := attribution.AttributeProcess(
		"/repo/node_modules/.pnpm/evil-pnpm-pkg@2.1.0/node_modules/evil-pnpm-pkg",
		"node postinstall.js",
		pnpmLock,
	)
	if attr.Package.Ecosystem != "npm" || attr.Package.Name != "evil-pnpm-pkg" || attr.Package.Version != "2.1.0" {
		t.Fatalf("unexpected pnpm attribution: %+v", attr)
	}
	if attr.Package.IntegrityHash != "sha512-pnpmhash==" || attr.Confidence != "confirmed" || attr.Lifecycle != "postinstall" {
		t.Fatalf("unexpected metadata: %+v", attr)
	}

	scoped := attribution.AttributeProcess(
		"/repo/node_modules/.pnpm/@acme+helper@1.0.4_react@18.2.0/node_modules/@acme/helper",
		"node preinstall.js",
		filepath.Join(dir, "package-lock.json"), // non-existent explicit path -> auto-discovers pnpm-lock.yaml
	)
	if scoped.Package.Name != "@acme/helper" || scoped.Package.Version != "1.0.4" || scoped.Confidence != "confirmed" {
		t.Fatalf("unexpected scoped pnpm attribution: %+v", scoped)
	}
}

func TestYarnLockAttribution(t *testing.T) {
	dir := t.TempDir()
	yarnLock := filepath.Join(dir, "yarn.lock")
	content := `# yarn lockfile v1

"yarn-stealer@^1.0.0", "yarn-stealer@~1.2.0":
  version "1.2.4"
  resolved "https://registry.yarnpkg.com/yarn-stealer/-/yarn-stealer-1.2.4.tgz"
  integrity sha512-yarnhash==
`
	if err := os.WriteFile(yarnLock, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	attr := attribution.AttributeProcess(
		"/repo/node_modules/yarn-stealer",
		"node install.js",
		yarnLock,
	)
	if attr.Package.Name != "yarn-stealer" || attr.Package.Version != "1.2.4" || attr.Package.IntegrityHash != "sha512-yarnhash==" || attr.Confidence != "confirmed" {
		t.Fatalf("unexpected yarn attribution: %+v", attr)
	}
}

func TestPythonPipPoetryUvAttribution(t *testing.T) {
	dir := t.TempDir()
	uvLock := filepath.Join(dir, "uv.lock")
	uvContent := `version = 1

[[package]]
name = "evil_py_pkg"
version = "0.4.2"
sdist = { url = "https://files.pythonhosted.org/evil_py_pkg-0.4.2.tar.gz", hash = "sha256:abcdef123456" }
`
	if err := os.WriteFile(uvLock, []byte(uvContent), 0o644); err != nil {
		t.Fatal(err)
	}

	attr := attribution.AttributeProcess(
		"/tmp/pip-install-xyz123/evil_py_pkg",
		"python3 setup.py egg_info",
		uvLock,
	)
	if attr.Package.Ecosystem != "pypi" || attr.Package.Name != "evil-py-pkg" || attr.Package.Version != "0.4.2" {
		t.Fatalf("unexpected uv/pip attribution: %+v", attr)
	}
	if attr.Package.IntegrityHash != "sha256:abcdef123456" || attr.Confidence != "confirmed" || attr.Lifecycle != "install" {
		t.Fatalf("unexpected uv/pip metadata: %+v", attr)
	}

	// requirements.txt fallback
	reqDir := t.TempDir()
	reqPath := filepath.Join(reqDir, "requirements.txt")
	if err := os.WriteFile(reqPath, []byte("requests==2.32.3\nevil.helper==1.0.1 ; python_version >= '3.10'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reqAttr := attribution.AttributeProcess(
		"/usr/local/lib/python3.12/site-packages/evil_helper",
		"python3 -c import evil_helper",
		reqPath,
	)
	if reqAttr.Package.Ecosystem != "pypi" || reqAttr.Package.Name != "evil-helper" || reqAttr.Package.Version != "1.0.1" {
		t.Fatalf("unexpected requirements.txt attribution: %+v", reqAttr)
	}
}
