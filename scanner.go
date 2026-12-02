package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type ruleDef struct {
	id       string
	category Category
	severity Severity
	message  string
	re       *regexp.Regexp
	codeOnly bool
	nonTest  bool
}

var (
	hunkHeaderRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

	secretRules = []ruleDef{
		{
			id:       "secret-openai",
			category: CatSecret,
			severity: SevFail,
			message:  "possible OpenAI API key in diff",
			re:       regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		},
		{
			id:       "secret-anthropic",
			category: CatSecret,
			severity: SevFail,
			message:  "possible Anthropic API key in diff",
			re:       regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
		},
		{
			id:       "secret-github",
			category: CatSecret,
			severity: SevFail,
			message:  "possible GitHub token in diff",
			re:       regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		},
		{
			id:       "secret-aws",
			category: CatSecret,
			severity: SevFail,
			message:  "possible AWS access key ID in diff",
			re:       regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		},
		{
			id:       "secret-google",
			category: CatSecret,
			severity: SevFail,
			message:  "possible Google API key in diff",
			re:       regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		},
		{
			id:       "secret-slack",
			category: CatSecret,
			severity: SevFail,
			message:  "possible Slack token in diff",
			re:       regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		},
		{
			id:       "secret-stripe",
			category: CatSecret,
			severity: SevFail,
			message:  "possible Stripe live key in diff",
			re:       regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{16,}\b`),
		},
		{
			id:       "secret-private-key",
			category: CatSecret,
			severity: SevFail,
			message:  "private key header committed",
			re:       regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----`),
		},
	}

	genericSecretRe = regexp.MustCompile(`(?i)\b[A-Za-z0-9_]*(?:api_key|apikey|secret|token|password|passwd|_pass)\b\s*[:=]\s*["']([^"'\s]{12,})["']`)

	winUserPathRe  = regexp.MustCompile(`(?i)\b[A-Z]:(?:[/\\]|\\\\)Users(?:[/\\]|\\\\)([A-Za-z0-9._-]+)(?:[/\\]|\\\\)`)
	unixUserPathRe = regexp.MustCompile(`(?:^|[\s"'(=])/(?:Users|home)/([A-Za-z0-9._-]+)/`)

	genericUsernames = map[string]bool{
		"you": true, "user": true, "username": true, "yourname": true,
		"example": true, "demo": true, "alice": true, "bob": true,
		"runner": true, "runneradmin": true, "ubuntu": true, "vscode": true,
		"app": true, "node": true, "root": true, "public": true, "default": true,
	}

	slopRules = []ruleDef{
		{
			id:       "slop-todo-implement",
			category: CatSlop,
			severity: SevWarn,
			message:  "placeholder TODO/FIXME left in code",
			re:       regexp.MustCompile(`(?i)\b(?:TODO(?:\s*:|\s*\([^)]*\)\s*:)?\s*(?:implement|add|fix|finish|replace|handle)|FIXME\b)`),
			codeOnly: true,
		},
		{
			id:       "slop-unimplemented-macro",
			category: CatSlop,
			severity: SevWarn,
			message:  "unimplemented placeholder left in code",
			re:       regexp.MustCompile(`\b(?:unimplemented!|todo!)\s*\(|raise\s+NotImplementedError\b|throw\s+new\s+Error\(\s*["']not implemented["']\s*\)`),
			codeOnly: true,
		},
		{
			id:       "slop-placeholder-comment",
			category: CatSlop,
			severity: SevWarn,
			message:  "AI placeholder comment left in code",
			re:       regexp.MustCompile(`(?i)(?://|#)\s*(?:placeholder|stub|rest of (?:the )?(?:code|implementation|file)|insert .* here)\b`),
			codeOnly: true,
		},
		{
			id:       "slop-empty-catch",
			category: CatSlop,
			severity: SevWarn,
			message:  "empty catch/except block swallows errors",
			re:       regexp.MustCompile(`\bcatch\s*\([^)]*\)\s*\{\s*\}|\bexcept(?:\s+[^:]+)?\s*:\s*pass\b`),
			codeOnly: true,
		},
		{
			id:       "debug-print",
			category: CatDebug,
			severity: SevWarn,
			message:  "leftover debug print statement",
			re:       regexp.MustCompile(`\b(?:console\.log|dbg!)\s*\(|(?:fmt\.Println|print)\(\s*["'](?:debug|here|test|todo)["']`),
			codeOnly: true,
			nonTest:  true,
		},
	}
)

func runGitDiff(repoDir string, staged bool) (string, error) {
	args := []string{"diff", "--no-color", "--unified=0"}
	if staged {
		args = append(args, "--cached")
	}
	cmd := exec.Command("git", args...)
	if repoDir != "" {
		cmd.Dir = repoDir
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("git diff failed: %s", msg)
	}
	return out.String(), nil
}

func runGitChangedFiles(repoDir string, staged bool) ([]string, error) {
	args := []string{"diff", "--name-only", "--diff-filter=ACMR"}
	if staged {
		args = append(args, "--cached")
	}
	cmd := exec.Command("git", args...)
	if repoDir != "" {
		cmd.Dir = repoDir
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git diff --name-only failed: %s", strings.TrimSpace(errBuf.String()))
	}
	var files []string
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		f := strings.TrimSpace(sc.Text())
		if f != "" {
			files = append(files, f)
		}
	}
	return files, nil
}

// ParseUnifiedDiff extracts added lines with their target file and 1-based line number.
func ParseUnifiedDiff(diffText string) ([]DiffLine, map[string]bool) {
	var lines []DiffLine
	files := make(map[string]bool)
	var currentFile string
	var currentLine int

	sc := bufio.NewScanner(strings.NewReader(diffText))
	// Raise token limit for long minified or JSON lines.
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if p == "/dev/null" {
				currentFile = ""
				continue
			}
			p = strings.TrimPrefix(p, "b/")
			currentFile = filepath.ToSlash(p)
			files[currentFile] = true
		case strings.HasPrefix(line, "@@ "):
			if m := hunkHeaderRe.FindStringSubmatch(line); len(m) == 2 {
				n, err := strconv.Atoi(m[1])
				if err == nil {
					currentLine = n
				}
			}
		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++"):
			if currentFile != "" {
				lines = append(lines, DiffLine{
					File: currentFile,
					Line: currentLine,
					Text: strings.TrimPrefix(line, "+"),
				})
				currentLine++
			}
		case strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---"):
			// Deleted lines do not advance the new file line counter.
		default:
			if strings.HasPrefix(line, " ") {
				currentLine++
			}
		}
	}
	return lines, files
}

func WalkPathLines(root string) ([]DiffLine, map[string]bool, error) {
	var lines []DiffLine
	files := make(map[string]bool)
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true,
		"dist": true, "build": true, "target": true, "__pycache__": true,
		".venv": true, "venv": true,
	}

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 1024*1024 {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(data, 0) >= 0 {
			return nil // skip unreadable or binary files
		}
		files[rel] = true
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		ln := 1
		for sc.Scan() {
			lines = append(lines, DiffLine{
				File: rel,
				Line: ln,
				Text: sc.Text(),
			})
			ln++
		}
		return nil
	})
	return lines, files, err
}

func isEnvFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if base == ".env" {
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		for _, okSuffix := range []string{".example", ".sample", ".template", ".dist"} {
			if strings.HasSuffix(base, okSuffix) {
				return false
			}
		}
		return true
	}
	return false
}

func isCodeFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
		".rs", ".java", ".kt", ".c", ".cpp", ".h", ".hpp", ".cs",
		".rb", ".php", ".sh", ".ps1", ".swift":
		return true
	default:
		return false
	}
}

func isTestFile(path string) bool {
	low := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(low)
	return strings.Contains(low, "/test/") ||
		strings.Contains(low, "/tests/") ||
		strings.Contains(low, "/__tests__/") ||
		strings.HasSuffix(base, "_test.go") ||
		strings.HasPrefix(base, "test_") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.")
}

func redactSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

func isPlaceholderSecret(val string) bool {
	low := strings.ToLower(val)
	placeholders := []string{
		"your_", "your-", "<", "${", "xxx", "changeme", "replace",
		"example", "dummy", "fake", "test_", "placeholder", "123456",
	}
	for _, p := range placeholders {
		if strings.Contains(low, p) {
			return true
		}
	}
	// Check low character variety (e.g., "aaaaaaaaaaaa")
	seen := make(map[rune]bool)
	for _, r := range val {
		seen[r] = true
	}
	return len(seen) < 4
}

func ScanLines(lines []DiffLine, files map[string]bool) []Finding {
	var findings []Finding

	for f := range files {
		if isEnvFile(f) {
			findings = append(findings, Finding{
				File:     f,
				Line:     1,
				Severity: SevFail,
				Category: CatSecret,
				Rule:     "staged-env-file",
				Message:  "environment file with potential secrets staged",
			})
		}
	}

	for _, dl := range lines {
		code := isCodeFile(dl.File)
		test := isTestFile(dl.File)

		for _, r := range secretRules {
			if r.re.MatchString(dl.Text) {
				findings = append(findings, Finding{
					File:     dl.File,
					Line:     dl.Line,
					Severity: r.severity,
					Category: r.category,
					Rule:     r.id,
					Message:  r.message,
					Snippet:  redactSnippet(dl.Text),
				})
			}
		}

		if m := genericSecretRe.FindStringSubmatch(dl.Text); len(m) == 2 && !isPlaceholderSecret(m[1]) {
			findings = append(findings, Finding{
				File:     dl.File,
				Line:     dl.Line,
				Severity: SevFail,
				Category: CatSecret,
				Rule:     "secret-generic-assignment",
				Message:  "hardcoded credential or secret assignment",
				Snippet:  redactSnippet(dl.Text),
			})
		}

		if m := winUserPathRe.FindStringSubmatch(dl.Text); len(m) == 2 && !genericUsernames[strings.ToLower(m[1])] {
			findings = append(findings, Finding{
				File:     dl.File,
				Line:     dl.Line,
				Severity: SevFail,
				Category: CatPersonalPath,
				Rule:     "personal-path-windows",
				Message:  fmt.Sprintf("hardcoded personal Windows path (user %q)", m[1]),
				Snippet:  redactSnippet(dl.Text),
			})
		}
		if m := unixUserPathRe.FindStringSubmatch(dl.Text); len(m) == 2 && !genericUsernames[strings.ToLower(m[1])] {
			findings = append(findings, Finding{
				File:     dl.File,
				Line:     dl.Line,
				Severity: SevFail,
				Category: CatPersonalPath,
				Rule:     "personal-path-unix",
				Message:  fmt.Sprintf("hardcoded personal Unix path (user %q)", m[1]),
				Snippet:  redactSnippet(dl.Text),
			})
		}

		for _, r := range slopRules {
			if r.codeOnly && !code {
				continue
			}
			if r.nonTest && test {
				continue
			}
			if r.re.MatchString(dl.Text) {
				findings = append(findings, Finding{
					File:     dl.File,
					Line:     dl.Line,
					Severity: r.severity,
					Category: r.category,
					Rule:     r.id,
					Message:  r.message,
					Snippet:  redactSnippet(dl.Text),
				})
			}
		}
	}

	return findings
}
