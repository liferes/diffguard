package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseUnifiedDiff(t *testing.T) {
	diff := `diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
-old = 1
+new = 2
+added = 3
`
	lines, files := ParseUnifiedDiff(diff)
	if !files["app.py"] {
		t.Fatalf("expected app.py in files map")
	}
	if len(lines) != 2 {
		t.Fatalf("expected 2 added lines, got %d", len(lines))
	}
	if lines[0].Line != 1 || lines[0].Text != "new = 2" {
		t.Fatalf("unexpected first line: %+v", lines[0])
	}
	if lines[1].Line != 2 || lines[1].Text != "added = 3" {
		t.Fatalf("unexpected second line: %+v", lines[1])
	}
}

func TestScanLinesSecretsAndEnv(t *testing.T) {
	lines := []DiffLine{
		{File: "cfg.py", Line: 4, Text: `OPENAI_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"`},
		{File: "cfg.py", Line: 5, Text: `EXAMPLE_KEY = "your_api_key_here_placeholder"`},
		{File: "cfg.py", Line: 6, Text: `REAL_PASS = "Tr0ub4dor&3!RealSecret"`},
	}
	files := map[string]bool{
		"cfg.py":       true,
		".env":         true,
		".env.example": true,
	}

	findings := ScanLines(lines, files)
	var rules []string
	for _, f := range findings {
		rules = append(rules, f.Rule)
	}
	joined := strings.Join(rules, ",")
	if !strings.Contains(joined, "staged-env-file") {
		t.Fatalf("expected staged-env-file finding, got %v", rules)
	}
	if !strings.Contains(joined, "secret-openai") {
		t.Fatalf("expected secret-openai finding, got %v", rules)
	}
	if !strings.Contains(joined, "secret-generic-assignment") {
		t.Fatalf("expected secret-generic-assignment finding, got %v", rules)
	}
	// .env.example must not trigger staged-env-file twice
	envCount := 0
	for _, f := range findings {
		if f.Rule == "staged-env-file" {
			envCount++
		}
	}
	if envCount != 1 {
		t.Fatalf("expected exactly 1 staged-env-file finding, got %d", envCount)
	}
}

func TestScanLinesPersonalPaths(t *testing.T) {
	lines := []DiffLine{
		{File: "main.go", Line: 10, Text: `p := "C:\\Users\\AliceSmith\\secret\\db.sqlite"`},
		{File: "main.go", Line: 11, Text: `p := "C:\\Users\\you\\Projects\\demo"`},
		{File: "main.go", Line: 12, Text: `u := "/home/roska/notes.txt"`},
	}
	files := map[string]bool{"main.go": true}
	findings := ScanLines(lines, files)
	if len(findings) != 2 {
		t.Fatalf("expected 2 personal path findings (excluding 'you'), got %d: %+v", len(findings), findings)
	}
}

func TestScanLinesSlopAndDebug(t *testing.T) {
	lines := []DiffLine{
		{File: "handler.ts", Line: 12, Text: `// TODO: implement auth check`},
		{File: "handler.ts", Line: 13, Text: `console.log("here")`},
		{File: "handler.test.ts", Line: 8, Text: `console.log("test debug")`},
		{File: "README.md", Line: 1, Text: `// TODO: implement`}, // non-code file ignored
	}
	files := map[string]bool{"handler.ts": true, "handler.test.ts": true, "README.md": true}
	findings := ScanLines(lines, files)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings in handler.ts, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Severity != SevWarn {
			t.Fatalf("expected WARN severity for slop/debug, got %s", f.Severity)
		}
	}
}

func TestRegistryCheckMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/express", "/pypi/requests/json", "/crates/serde":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ep := RegistryEndpoints{
		NPM:    srv.URL + "/npm",
		PyPI:   srv.URL + "/pypi",
		Crates: srv.URL + "/crates",
	}

	refs := []depRef{
		{Ecosystem: "npm", Name: "express", File: "package.json", Line: 1},
		{Ecosystem: "npm", Name: "ai-hallucinated-pkg-xyz", File: "package.json", Line: 1},
		{Ecosystem: "pypi", Name: "requests", File: "requirements.txt", Line: 1},
		{Ecosystem: "crates", Name: "fake-crate-999", File: "Cargo.toml", Line: 5},
	}

	findings := CheckRegistries(refs, ep, 2*time.Second)
	if len(findings) != 2 {
		t.Fatalf("expected 2 hallucinated package findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Severity != SevFail || f.Category != CatHallucinated {
			t.Fatalf("unexpected finding: %+v", f)
		}
	}
}

func TestManageHookLifecycle(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}

	msg, err := ManageHook("install", tmp, false)
	if err != nil || !strings.Contains(msg, "installed") {
		t.Fatalf("install failed: %v %s", err, msg)
	}
	msg, err = ManageHook("status", tmp, false)
	if err != nil || !strings.Contains(msg, "installed") {
		t.Fatalf("status failed: %v %s", err, msg)
	}
	msg, err = ManageHook("uninstall", tmp, false)
	if err != nil || !strings.Contains(msg, "removed") {
		t.Fatalf("uninstall failed: %v %s", err, msg)
	}
}

func TestRunPathStrictExitCodes(t *testing.T) {
	tmp := t.TempDir()
	filePath := filepath.Join(tmp, "demo.py")
	if err := os.WriteFile(filePath, []byte("def f():\n    raise NotImplementedError\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"--path", tmp, "--offline"}); code != 0 {
		t.Fatalf("expected exit 0 without --strict for warning-only, got %d", code)
	}
	if code := run([]string{"--path", tmp, "--offline", "--strict"}); code != 1 {
		t.Fatalf("expected exit 1 with --strict, got %d", code)
	}
}
