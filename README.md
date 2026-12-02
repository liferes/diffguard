# diffguard

Pre-commit and diff guard for developers and AI-assisted workflows. Single compiled binary, zero runtime dependencies.

## What it catches

- **FAIL (exit 1):**
  - Staged `.env` files (`.env.example`, `.env.sample`, `.env.template`, `.env.dist` are allowed)
  - API keys, tokens, private key headers, and hardcoded credential assignments
  - Personal machine paths (`C:\Users\<name>\`, `/Users/<name>/`, `/home/<name>/`)
  - Hallucinated or squatted packages in `package.json`, `requirements*.txt`, `pyproject.toml`, and `Cargo.toml` (auto-checked against npm, PyPI, and crates.io with a 2s timeout when manifest files change; use `--offline` to skip)
- **WARN (exit 0 unless `--strict`):**
  - Placeholder `TODO` / `FIXME` comments, `unimplemented!()`, `todo!()`, `NotImplementedError`, stub comments
  - Empty `catch` / `except: pass` blocks
  - Leftover debug prints in non-test files

## Usage

```sh
diffguard                    # scan staged git diff (default)
diffguard --unstaged         # scan unstaged changes
diffguard --path ./src       # scan a directory
diffguard --strict           # fail (exit 1) on warnings too
diffguard --offline          # skip online package registry checks
diffguard --json             # emit JSON v1.0 report
```

## Git pre-commit hook

```sh
diffguard --hook install     # install .git/hooks/pre-commit
diffguard --hook status      # check hook status
diffguard --hook uninstall   # remove diffguard hook
```

Skip once with `DIFFGUARD_SKIP=1 git commit ...` or `git commit --no-verify`.

## Build & test

```sh
go test ./...
go build -o diffguard.exe .
```
