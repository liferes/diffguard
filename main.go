package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("diffguard", flag.ContinueOnError)
	var (
		staged   = fs.Bool("staged", false, "scan staged git diff (default)")
		unstaged = fs.Bool("unstaged", false, "scan unstaged git diff")
		scanPath = fs.String("path", "", "scan files in directory instead of git diff")
		strict   = fs.Bool("strict", false, "treat warnings (slop, debug prints) as FAIL (exit 1)")
		offline  = fs.Bool("offline", false, "skip online package registry checks")
		asJSON   = fs.Bool("json", false, "output JSON v1.0 report")
		hookAct  = fs.String("hook", "", "manage git pre-commit hook: install, uninstall, status")
		force    = fs.Bool("force", false, "allow overwriting/removing non-diffguard hook")
		showVer  = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `diffguard %s - catch secrets, hallucinated packages, and AI slop before commit

Usage:
  diffguard [flags]

Flags:
  --staged              Scan staged git diff (default)
  --unstaged            Scan unstaged git diff
  --path <dir>          Scan files in a directory instead of git diff
  --strict              Fail (exit 1) on warnings as well as errors
  --offline             Skip npm / PyPI / crates.io package verification
  --json                Emit JSON v1.0 report
  --hook <action>       Manage git pre-commit hook (install | uninstall | status)
  --force               Force hook install/uninstall over existing hook
  --version             Print version
  -h, --help            Show help

Exit codes:
  0  Clean (or warnings only without --strict)
  1  Blocked (FAIL findings, or WARN findings with --strict)
  2  Usage or runtime error
`, version)
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	if *showVer {
		fmt.Printf("diffguard %s\n", version)
		return 0
	}

	if *hookAct != "" {
		msg, err := ManageHook(*hookAct, *scanPath, *force)
		if err != nil {
			fmt.Fprintf(os.Stderr, "diffguard: %v\n", err)
			return 2
		}
		fmt.Println(msg)
		return 0
	}

	if *staged && *unstaged {
		fmt.Fprintln(os.Stderr, "diffguard: --staged and --unstaged cannot be used together")
		return 2
	}

	var (
		lines []DiffLine
		files map[string]bool
		mode  string
		err   error
	)

	if *scanPath != "" {
		mode = "path"
		lines, files, err = WalkPathLines(*scanPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "diffguard: %v\n", err)
			return 2
		}
	} else {
		useStaged := !*unstaged
		if useStaged {
			mode = "staged"
		} else {
			mode = "unstaged"
		}
		diffText, err := runGitDiff("", useStaged)
		if err != nil {
			fmt.Fprintf(os.Stderr, "diffguard: %v\n", err)
			return 2
		}
		lines, files = ParseUnifiedDiff(diffText)
		if changed, err := runGitChangedFiles("", useStaged); err == nil {
			for _, f := range changed {
				files[f] = true
			}
		}
	}

	findings := ScanLines(lines, files)

	if !*offline {
		refs := ExtractDepsFromDiff(lines, files, *scanPath)
		regFindings := CheckRegistries(refs, defaultEndpoints, 2*time.Second)
		findings = append(findings, regFindings...)
	}

	var fails, warns int
	for i := range findings {
		if *strict && findings[i].Severity == SevWarn && findings[i].Category != CatRegistryNotice {
			findings[i].Severity = SevFail
		}
		if findings[i].Severity == SevFail {
			fails++
		} else {
			warns++
		}
	}

	exitCode := 0
	if fails > 0 {
		exitCode = 1
	}

	if findings == nil {
		findings = []Finding{}
	}

	report := Report{
		Version: "1.0",
		Mode:    mode,
		Strict:  *strict,
		Offline: *offline,
		Summary: Summary{
			FilesScanned: len(files),
			LinesAdded:   len(lines),
			FailCount:    fails,
			WarnCount:    warns,
		},
		Findings: findings,
		ExitCode: exitCode,
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return exitCode
	}

	printHumanReport(report)
	return exitCode
}

func printHumanReport(r Report) {
	if len(r.Findings) == 0 {
		fmt.Printf("diffguard: clean (%d files, %d lines added)\n", r.Summary.FilesScanned, r.Summary.LinesAdded)
		return
	}
	for _, f := range r.Findings {
		fmt.Printf("[%s] %s:%d (%s) %s\n", f.Severity, f.File, f.Line, f.Rule, f.Message)
		if f.Snippet != "" {
			fmt.Printf("       %s\n", f.Snippet)
		}
	}
	fmt.Printf("\nsummary: %d fail, %d warn (%d files scanned)\n",
		r.Summary.FailCount, r.Summary.WarnCount, r.Summary.FilesScanned)
}
