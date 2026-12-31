package attribution

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/buildlens/buildlens/pkg/runschema"
	"gopkg.in/yaml.v3"
)

// IsPackageBuildContext reports whether cwd (or a Python build command) indicates
// a dependency's own lifecycle/build execution rather than an app command or AI agent
// invoking a CLI binary from node_modules.
func IsPackageBuildContext(cwd, cmdline string) bool {
	normCwd := filepath.ToSlash(cwd)
	if strings.Contains(normCwd, "node_modules/") {
		return true
	}
	if pipDirPkgRe.MatchString(normCwd) || uvCachePkgRe.MatchString(normCwd) {
		return true
	}
	normCmd := filepath.ToSlash(cmdline)
	return strings.Contains(normCmd, "setup.py") || strings.Contains(normCmd, "pep517")
}

// inferEcosystemAndPackage detects ecosystem, package name, version hint (if embedded
// in pnpm store or cache path), and lifecycle from cwd and cmdline.
func inferEcosystemAndPackage(cwd, cmdline string) (ecosystem, pkgName, verHint, lifecycle string) {
	normCwd := filepath.ToSlash(cwd)
	normCmd := filepath.ToSlash(cmdline)

	// 1. Check pnpm store path: node_modules/.pnpm/<encoded>@<ver>/node_modules/<pkg>
	if strings.Contains(normCwd, "node_modules/.pnpm/") || strings.Contains(normCmd, "node_modules/.pnpm/") {
		target := normCwd
		if !strings.Contains(target, "node_modules/.pnpm/") {
			target = normCmd
		}
		if p, v := parsePnpmStorePath(target); p != "" {
			return "npm", p, v, detectNpmLifecycle(cmdline)
		}
	}

	// 2. Standard npm/yarn node_modules/<pkg>
	if pkg, life := InferPackageFromCwd(cwd, cmdline); pkg != "" {
		return "npm", pkg, "", life
	}

	// 3. Python pip / uv / poetry build dirs & site-packages
	if pyPkg := inferPythonFromPaths(normCwd, normCmd); pyPkg != "" {
		return "pypi", normalizePyName(pyPkg), "", detectPythonLifecycle(cmdline, normCwd)
	}

	return "", "", "", ""
}

// parsePnpmStorePath extracts package name and version from a pnpm store path like
// .../node_modules/.pnpm/evil-pkg@1.2.3/node_modules/evil-pkg or
// .../node_modules/.pnpm/@scope+pkg@1.2.3_peer@2.0.0/node_modules/@scope/pkg.
func parsePnpmStorePath(normPath string) (pkgName, version string) {
	idx := strings.LastIndex(normPath, "node_modules/.pnpm/")
	if idx == -1 {
		return "", ""
	}
	rest := normPath[idx+len("node_modules/.pnpm/"):]
	seg := strings.SplitN(rest, "/", 2)[0]
	// Strip peer dependency suffix after '_' (e.g. pkg@1.2.3_react@18.0.0)
	if under := strings.Index(seg, "_"); under != -1 {
		// Only strip if the underscore is after the version '@'
		if at := strings.LastIndex(seg[:under], "@"); at > 0 {
			seg = seg[:under]
		}
	}
	// If inner node_modules/<pkg> exists, prefer it for exact scoped name
	if innerIdx := strings.LastIndex(rest, "node_modules/"); innerIdx != -1 {
		sub := rest[innerIdx+len("node_modules/"):]
		parts := strings.Split(sub, "/")
		if len(parts) > 0 && parts[0] != "" {
			if strings.HasPrefix(parts[0], "@") && len(parts) > 1 {
				pkgName = parts[0] + "/" + parts[1]
			} else {
				pkgName = parts[0]
			}
		}
	}
	// Extract version from seg (<name>@<ver>)
	if at := strings.LastIndex(seg, "@"); at > 0 {
		rawName := strings.ReplaceAll(seg[:at], "+", "/")
		version = seg[at+1:]
		if pkgName == "" {
			pkgName = rawName
		}
	}
	return pkgName, version
}

var (
	pipDirPkgRe   = regexp.MustCompile(`pip-(?:install|unpack|wheel|req-build)-[^/]+/([A-Za-z0-9_.\-]+)`)
	uvCachePkgRe  = regexp.MustCompile(`/uv/(?:sdists|builds)[^/]*/(?:[^/]+/)?([A-Za-z0-9_.\-]+)-([0-9][^/]*)`)
	sitePkgRe     = regexp.MustCompile(`(?:site-packages|dist-packages)/([A-Za-z0-9_.\-]+?)(?:-[0-9][^/]*\.dist-info)?(?:/|$)`)
	pipCmdInstall = regexp.MustCompile(`(?:^|\s)(?:pip|pip3|uv\s+pip)\s+install\s+.*?([A-Za-z0-9_.\-]+)(?:[=<>!~\s]|$)`)
)

func inferPythonFromPaths(normCwd, normCmd string) string {
	for _, s := range []string{normCwd, normCmd} {
		if m := pipDirPkgRe.FindStringSubmatch(s); len(m) > 1 {
			name := m[1]
			if name != "build" && name != "src" && !strings.HasSuffix(name, ".py") {
				return name
			}
		}
		if m := uvCachePkgRe.FindStringSubmatch(s); len(m) > 1 {
			return m[1]
		}
		if m := sitePkgRe.FindStringSubmatch(s); len(m) > 1 {
			name := m[1]
			if name != "__pycache__" && name != "pip" && name != "setuptools" && name != "wheel" {
				return name
			}
		}
	}
	if strings.Contains(normCmd, "setup.py") || strings.Contains(normCmd, "pep517") || strings.Contains(normCmd, "pyproject") {
		base := filepath.Base(normCwd)
		if base != "" && base != "." && base != "/" && !strings.HasPrefix(base, "pip-req-build-") && !strings.HasPrefix(base, "pip-install-") {
			return base
		}
	}
	if m := pipCmdInstall.FindStringSubmatch(normCmd); len(m) > 1 {
		flag := m[1]
		if !strings.HasPrefix(flag, "-") && flag != "." && flag != "-r" {
			return flag
		}
	}
	return ""
}

func detectNpmLifecycle(cmdline string) string {
	lowerCmd := strings.ToLower(cmdline)
	switch {
	case strings.Contains(lowerCmd, "postinstall"):
		return "postinstall"
	case strings.Contains(lowerCmd, "preinstall"):
		return "preinstall"
	case strings.Contains(lowerCmd, "install"):
		return "install"
	case strings.Contains(lowerCmd, "build"):
		return "build"
	case strings.Contains(lowerCmd, "test"):
		return "test"
	}
	return ""
}

func detectPythonLifecycle(cmdline, normCwd string) string {
	lower := strings.ToLower(cmdline)
	switch {
	case strings.Contains(lower, "setup.py"),
		strings.Contains(lower, "egg_info"),
		strings.Contains(lower, "bdist_wheel"),
		strings.Contains(lower, "pep517"),
		strings.Contains(lower, "pip install"),
		strings.Contains(normCwd, "pip-install-"),
		strings.Contains(normCwd, "pip-req-build-"),
		strings.Contains(normCwd, "/uv/"):
		return "install"
	case strings.Contains(lower, "pytest"), strings.Contains(lower, "unittest"):
		return "test"
	case strings.Contains(normCwd, "site-packages/") || strings.Contains(normCwd, "dist-packages/"):
		return "runtime"
	}
	return "install"
}

// normalizePyName applies PEP 503 package name normalization.
func normalizePyName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.ReplaceAll(s, ".", "-")
	return s
}

// ResolveAnyLockfile searches one or more lockfile paths (comma-separated, directory,
// or explicit file) and resolves package version and integrity hash across npm, pnpm,
// yarn, and Python lockfiles.
func ResolveAnyLockfile(lockfilePath, ecosystem, pkgName string) (version, integrity string) {
	if pkgName == "" {
		return "", ""
	}
	candidates := expandLockfileCandidates(lockfilePath, ecosystem)
	for _, p := range candidates {
		switch {
		case strings.HasSuffix(p, "package-lock.json"):
			if v, h, err := resolvePackageLockJSON(p, pkgName); err == nil && v != "" {
				return v, h
			}
		case strings.HasSuffix(p, "pnpm-lock.yaml"):
			if v, h, err := resolvePnpmLockYAML(p, pkgName); err == nil && v != "" {
				return v, h
			}
		case strings.HasSuffix(p, "yarn.lock"):
			if v, h, err := resolveYarnLock(p, pkgName); err == nil && v != "" {
				return v, h
			}
		case strings.HasSuffix(p, "poetry.lock"):
			if v, h, err := resolveTomlLock(p, pkgName); err == nil && v != "" {
				return v, h
			}
		case strings.HasSuffix(p, "uv.lock"):
			if v, h, err := resolveTomlLock(p, pkgName); err == nil && v != "" {
				return v, h
			}
		case strings.HasSuffix(p, "requirements.txt"):
			if v, err := resolveRequirementsTxt(p, pkgName); err == nil && v != "" {
				return v, ""
			}
		}
	}
	return "", ""
}

func expandLockfileCandidates(lockfilePath, ecosystem string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}

	var dirs []string
	for _, part := range strings.Split(lockfilePath, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err == nil && info.IsDir() {
			dirs = append(dirs, p)
		} else {
			add(p)
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	if len(dirs) == 0 {
		dirs = []string{"."}
	}

	var defaults []string
	if ecosystem == "pypi" {
		defaults = []string{"uv.lock", "poetry.lock", "requirements.txt"}
	} else {
		defaults = []string{"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "requirements.txt"}
	}

	for _, dir := range dirs {
		for _, name := range defaults {
			cand := filepath.Join(dir, name)
			if _, err := os.Stat(cand); err == nil {
				add(cand)
			}
		}
	}
	return out
}

func resolvePackageLockJSON(lockfilePath, pkgName string) (version, integrity string, err error) {
	b, err := os.ReadFile(lockfilePath)
	if err != nil {
		return "", "", err
	}
	var lf Lockfile
	if err := json.Unmarshal(b, &lf); err != nil {
		return "", "", err
	}
	if pkg, ok := lf.Packages["node_modules/"+pkgName]; ok {
		return pkg.Version, pkg.Integrity, nil
	}
	if pkg, ok := lf.Dependencies[pkgName]; ok {
		return pkg.Version, pkg.Integrity, nil
	}
	return "", "", nil
}

// resolvePnpmLockYAML parses pnpm-lock.yaml (v5/v6/v9) packages map.
func resolvePnpmLockYAML(path, pkgName string) (version, integrity string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	var doc struct {
		Packages map[string]struct {
			Version    string `yaml:"version"`
			Resolution struct {
				Integrity string `yaml:"integrity"`
			} `yaml:"resolution"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return "", "", err
	}
	for key, entry := range doc.Packages {
		name, ver := parsePnpmLockKey(key)
		if name == pkgName {
			if entry.Version != "" {
				ver = entry.Version
			}
			return ver, entry.Resolution.Integrity, nil
		}
	}
	return "", "", nil
}

// parsePnpmLockKey parses keys across pnpm lockfile versions:
//   v5: /pkg/1.2.3 or /@scope/pkg/1.2.3
//   v6: /pkg@1.2.3 or /@scope/pkg@1.2.3(peer@1.0)
//   v9: pkg@1.2.3 or @scope/pkg@1.2.3
func parsePnpmLockKey(key string) (name, version string) {
	k := strings.TrimPrefix(key, "/")
	if paren := strings.Index(k, "("); paren != -1 {
		k = k[:paren]
	}
	if under := strings.Index(k, "_"); under != -1 {
		if at := strings.LastIndex(k[:under], "@"); at > 0 {
			k = k[:under]
		}
	}
	if at := strings.LastIndex(k, "@"); at > 0 {
		return k[:at], k[at+1:]
	}
	// v5 slash-separated: pkg/1.2.3 or @scope/pkg/1.2.3
	parts := strings.Split(k, "/")
	if strings.HasPrefix(k, "@") && len(parts) >= 3 {
		return parts[0] + "/" + parts[1], parts[2]
	}
	if len(parts) >= 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

// resolveYarnLock parses Yarn classic (v1) and Yarn Berry (YAML) lockfiles.
func resolveYarnLock(path, pkgName string) (version, integrity string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(b)))
	inMatch := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if trimmed == "" {
				if inMatch && version != "" {
					return version, integrity, nil
				}
				inMatch = false
				version, integrity = "", ""
			}
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if inMatch && version != "" {
				return version, integrity, nil
			}
			inMatch = yarnHeaderMatchesPkg(trimmed, pkgName)
			version, integrity = "", ""
			continue
		}
		if !inMatch {
			continue
		}
		// Classic: `version "1.2.3"` / Berry: `version: 1.2.3`
		if val, ok := parseYarnKV(trimmed, "version"); ok {
			version = val
		} else if val, ok := parseYarnKV(trimmed, "integrity"); ok {
			integrity = val
		} else if val, ok := parseYarnKV(trimmed, "checksum"); ok && integrity == "" {
			integrity = val
		}
	}
	if inMatch && version != "" {
		return version, integrity, nil
	}
	return "", "", nil
}

func yarnHeaderMatchesPkg(header, pkgName string) bool {
	h := strings.TrimSuffix(header, ":")
	for _, spec := range strings.Split(h, ",") {
		s := strings.TrimSpace(spec)
		s = strings.Trim(s, `"'`)
		if at := strings.LastIndex(s, "@"); at > 0 && s[:at] == pkgName {
			return true
		}
	}
	return false
}

func parseYarnKV(line, key string) (string, bool) {
	for _, prefix := range []string{key + ": ", key + " "} {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			return strings.Trim(strings.TrimSpace(rest), `"'`), true
		}
	}
	return "", false
}

// resolveTomlLock parses [[package]] stanzas in poetry.lock and uv.lock.
func resolveTomlLock(path, pkgName string) (version, integrity string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	target := normalizePyName(pkgName)
	var curName, curVer, curHash string
	flush := func() bool {
		return normalizePyName(curName) == target && curVer != ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(b)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			if flush() {
				return curVer, curHash, nil
			}
			curName, curVer, curHash = "", "", ""
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			key := strings.TrimSpace(k)
			val := strings.Trim(strings.TrimSpace(v), `"'`)
			switch key {
			case "name":
				curName = val
			case "version":
				curVer = val
			case "hash":
				if curHash == "" {
					curHash = val
				}
			}
			if curHash == "" && strings.Contains(line, "sha256:") {
				if idx := strings.Index(line, "sha256:"); idx != -1 {
					end := strings.IndexAny(line[idx:], `"',] `)
					if end == -1 {
						curHash = line[idx:]
					} else {
						curHash = line[idx : idx+end]
					}
				}
			}
		}
	}
	if flush() {
		return curVer, curHash, nil
	}
	return "", "", nil
}

// resolveRequirementsTxt matches pinned lines (`pkg==1.2.3`) in requirements.txt.
func resolveRequirementsTxt(path, pkgName string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	target := normalizePyName(pkgName)
	scanner := bufio.NewScanner(strings.NewReader(string(b)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if semi := strings.Index(line, ";"); semi != -1 {
			line = strings.TrimSpace(line[:semi])
		}
		if eq := strings.Index(line, "=="); eq != -1 {
			name := line[:eq]
			if br := strings.Index(name, "["); br != -1 {
				name = name[:br]
			}
			if normalizePyName(name) == target {
				ver := strings.Fields(line[eq+2:])
				if len(ver) > 0 {
					return strings.TrimRight(ver[0], ` \,`), nil
				}
			}
		}
	}
	return "", nil
}

func attributeEcosystemProcess(cwd, cmdline, lockfilePath string) runschema.Attribution {
	eco, pkgName, verHint, lifecycle := inferEcosystemAndPackage(cwd, cmdline)
	if pkgName == "" {
		return runschema.UnknownAttribution()
	}

	version, integrity := ResolveAnyLockfile(lockfilePath, eco, pkgName)
	if version == "" && verHint != "" {
		version = verHint
	}

	confidence := "probable"
	if version != "" && integrity != "" {
		confidence = "confirmed"
	} else if eco == "pypi" && version != "" {
		confidence = "confirmed"
	}

	return runschema.Attribution{
		Package: runschema.PackageID{
			Ecosystem:     eco,
			Name:          pkgName,
			Version:       version,
			IntegrityHash: integrity,
		},
		Confidence: confidence,
		Lifecycle:  lifecycle,
	}
}
