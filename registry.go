package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type RegistryEndpoints struct {
	NPM    string
	PyPI   string
	Crates string
}

var defaultEndpoints = RegistryEndpoints{
	NPM:    "https://registry.npmjs.org",
	PyPI:   "https://pypi.org/pypi",
	Crates: "https://crates.io/api/v1/crates",
}

type depRef struct {
	Ecosystem string
	Name      string
	File      string
	Line      int
}

var (
	reqLineRe   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)`)
	cargoDepRe  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_-]*)\s*=`)
	pyProjectRe = regexp.MustCompile(`["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?(?:\s*(?:==|>=|<=|~=|!=|>|<|@).*)?["']`)
)

func isManifestFile(path string) string {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "package.json":
		return "npm"
	case "requirements.txt", "pyproject.toml":
		return "pypi"
	case "cargo.toml":
		return "crates"
	default:
		if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
			return "pypi"
		}
		return ""
	}
}

func ExtractDepsFromDiff(lines []DiffLine, files map[string]bool, repoDir string) []depRef {
	var refs []depRef
	seen := make(map[string]bool)
	addRef := func(eco, name, file string, line int) {
		key := eco + ":" + strings.ToLower(name)
		if name == "" || seen[key] {
			return
		}
		seen[key] = true
		refs = append(refs, depRef{Ecosystem: eco, Name: name, File: file, Line: line})
	}

	// For package.json, parse the actual file on disk if available, or fall back to added lines.
	for f := range files {
		eco := isManifestFile(f)
		if eco == "" {
			continue
		}
		base := strings.ToLower(filepath.Base(f))
		if base == "package.json" {
			fullPath := f
			if repoDir != "" && !filepath.IsAbs(f) {
				fullPath = filepath.Join(repoDir, filepath.FromSlash(f))
			}
			if data, err := os.ReadFile(fullPath); err == nil {
				for _, pkg := range parsePackageJSONDeps(data) {
					addRef("npm", pkg, f, 1)
				}
			}
		}
	}

	for _, dl := range lines {
		eco := isManifestFile(dl.File)
		if eco == "" {
			continue
		}
		base := strings.ToLower(filepath.Base(dl.File))
		trimmed := strings.TrimSpace(dl.Text)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		switch {
		case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
			if strings.HasPrefix(trimmed, "-") || strings.Contains(trimmed, "://") {
				continue
			}
			if m := reqLineRe.FindStringSubmatch(trimmed); len(m) == 2 {
				addRef("pypi", m[1], dl.File, dl.Line)
			}
		case base == "pyproject.toml":
			if strings.Contains(trimmed, "=") && !strings.HasPrefix(trimmed, "\"") && !strings.HasPrefix(trimmed, "'") {
				continue
			}
			if m := pyProjectRe.FindStringSubmatch(trimmed); len(m) == 2 {
				addRef("pypi", m[1], dl.File, dl.Line)
			}
		case base == "cargo.toml":
			if strings.HasPrefix(trimmed, "[") {
				continue
			}
			if m := cargoDepRe.FindStringSubmatch(trimmed); len(m) == 2 {
				name := m[1]
				// Ignore standard Cargo.toml metadata keys.
				if !isCargoMetadataKey(name) {
					addRef("crates", name, dl.File, dl.Line)
				}
			}
		}
	}

	return refs
}

func isCargoMetadataKey(k string) bool {
	switch strings.ToLower(k) {
	case "name", "version", "edition", "authors", "description", "license",
		"repository", "homepage", "documentation", "readme", "keywords",
		"categories", "workspace", "members", "resolver", "default-members",
		"path", "git", "branch", "tag", "rev", "features", "default",
		"optional", "package":
		return true
	default:
		return false
	}
}

func parsePackageJSONDeps(data []byte) []string {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	var pkgs []string
	for _, sec := range []string{"dependencies", "devDependencies", "peerDependencies", "optionalDependencies"} {
		block, ok := raw[sec]
		if !ok {
			continue
		}
		var deps map[string]string
		if err := json.Unmarshal(block, &deps); err == nil {
			for name, ver := range deps {
				if strings.HasPrefix(ver, "file:") || strings.HasPrefix(ver, "link:") ||
					strings.HasPrefix(ver, "workspace:") || strings.HasPrefix(ver, "git+") {
					continue
				}
				pkgs = append(pkgs, name)
			}
		}
	}
	return pkgs
}

func CheckRegistries(refs []depRef, endpoints RegistryEndpoints, timeout time.Duration) []Finding {
	if len(refs) == 0 {
		return nil
	}
	client := &http.Client{Timeout: timeout}
	var findings []Finding
	warnedOffline := false

	for _, ref := range refs {
		exists, err := packageExists(client, endpoints, ref.Ecosystem, ref.Name)
		if err != nil {
			if !warnedOffline {
				warnedOffline = true
				findings = append(findings, Finding{
					File:     ref.File,
					Line:     ref.Line,
					Severity: SevWarn,
					Category: CatRegistryNotice,
					Rule:     "registry-unreachable",
					Message:  fmt.Sprintf("skipped registry verification (%v); use --offline to silence", err),
				})
			}
			continue
		}
		if !exists {
			findings = append(findings, Finding{
				File:     ref.File,
				Line:     ref.Line,
				Severity: SevFail,
				Category: CatHallucinated,
				Rule:     "hallucinated-package",
				Message:  fmt.Sprintf("%s package %q not found on registry (possible hallucination/slopsquat)", ref.Ecosystem, ref.Name),
			})
		}
	}

	return findings
}

func packageExists(client *http.Client, ep RegistryEndpoints, eco, name string) (bool, error) {
	var targetURL string
	switch eco {
	case "npm":
		targetURL = strings.TrimRight(ep.NPM, "/") + "/" + url.PathEscape(name)
	case "pypi":
		targetURL = strings.TrimRight(ep.PyPI, "/") + "/" + url.PathEscape(name) + "/json"
	case "crates":
		targetURL = strings.TrimRight(ep.Crates, "/") + "/" + url.PathEscape(name)
	default:
		return true, nil
	}

	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "diffguard/0.1.0 (https://github.com/liferes/diffguard)")

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("registry HTTP %d", resp.StatusCode)
	}
}

// Unused import guard for bufio if needed later — kept clean.
var _ = bufio.NewScanner
