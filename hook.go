package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const hookMarker = "# managed-by: diffguard"

const hookScript = `#!/bin/sh
` + hookMarker + `
if [ "$DIFFGUARD_SKIP" = "1" ]; then
  exit 0
fi
diffguard --staged
`

func findGitHooksDir(startDir string) (string, error) {
	dir := startDir
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return "", err
		}
	}
	for {
		gitPath := filepath.Join(dir, ".git")
		if info, err := os.Stat(gitPath); err == nil && info.IsDir() {
			return filepath.Join(gitPath, "hooks"), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("not inside a git repository")
		}
		dir = parent
	}
}

func ManageHook(action, startDir string, force bool) (string, error) {
	hooksDir, err := findGitHooksDir(startDir)
	if err != nil {
		return "", err
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")

	switch action {
	case "status":
		data, err := os.ReadFile(hookPath)
		if os.IsNotExist(err) {
			return "pre-commit hook: not installed", nil
		}
		if err != nil {
			return "", err
		}
		if strings.Contains(string(data), hookMarker) {
			return fmt.Sprintf("pre-commit hook: installed (%s)", hookPath), nil
		}
		return fmt.Sprintf("pre-commit hook: custom hook present (%s)", hookPath), nil

	case "install":
		if err := os.MkdirAll(hooksDir, 0o755); err != nil {
			return "", err
		}
		if data, err := os.ReadFile(hookPath); err == nil {
			if !strings.Contains(string(data), hookMarker) && !force {
				return "", fmt.Errorf("existing pre-commit hook at %s (use --force to overwrite)", hookPath)
			}
		}
		if err := os.WriteFile(hookPath, []byte(hookScript), 0o755); err != nil {
			return "", err
		}
		return fmt.Sprintf("installed diffguard pre-commit hook at %s", hookPath), nil

	case "uninstall":
		data, err := os.ReadFile(hookPath)
		if os.IsNotExist(err) {
			return "pre-commit hook: not installed", nil
		}
		if err != nil {
			return "", err
		}
		if !strings.Contains(string(data), hookMarker) && !force {
			return "", fmt.Errorf("pre-commit hook at %s is not managed by diffguard (use --force to remove)", hookPath)
		}
		if err := os.Remove(hookPath); err != nil {
			return "", err
		}
		return fmt.Sprintf("removed diffguard pre-commit hook (%s)", hookPath), nil

	default:
		return "", fmt.Errorf("unknown hook action %q (use install, uninstall, or status)", action)
	}
}
