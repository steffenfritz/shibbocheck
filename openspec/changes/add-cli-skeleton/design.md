# Design

## Context

Empty repository: only README, .gitignore and the requirements in CLAUDE.md. Constraints: Go, standard library only, must build for Linux, FreeBSD and Windows. See proposal.md for motivation and specs/ for the behavior.

## Goals / Non-Goals

**Goals:**
- A frame where adding a check means writing one function plus its test, and adding it to one list.
- Every behavior in the specs is testable without building the binary.

**Non-Goals:**
- No plugin system, config file, logging framework, colored output or JSON output.
- No concurrency between checks. Checks run sequentially in list order.

## Decisions

### Layout
```
cmd/shibbocheck/main.go      os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
cmd/shibbocheck/run.go       subcommand dispatch, flag parsing, validation
internal/finding/            Finding, Severity, text report, TSV writer, exit code
internal/checks/             Target, Check, Local and Remote lists (empty for now)
```
`run` takes args and writers and returns the exit code, so CLI tests call it directly. Alternative: test the built binary with `os/exec`. That is slower, and the build is needed only for the cross-compile check in CI.

Two internal packages, not one: checks import `finding`, and `finding` must not know about checks. A package per check category waits until real checks exist.

### Severity as an ordered int
`type Severity int` with constants `Info` < `Low` < `Medium` < `High` < `Critical` and a `String()` method. Sorting and the exit-code rule become plain comparisons. Alternative: string constants plus a rank map. That adds code and gains nothing.

### Check registration
```go
type Target struct { IdPHome string; URL *url.URL }
type Check struct {
    ID  string
    Run func(Target) ([]finding.Finding, error)
}
var Local, Remote []Check
```
Lists are plain slice literals in `internal/checks`. Alternative: self-registration via `init()`. That hides the order and makes tests depend on import side effects. A shared `Target` keeps a single signature. Each check uses the field of its mode.

### Flags
One `flag.FlagSet` per subcommand with `ContinueOnError` and output to stderr. Parse errors map to exit code 2. Go's `flag` stops at the first positional argument, so leftover positional arguments are rejected as a usage error.

### TSV
Written by hand with `strings.Replacer` for escaping, not `encoding/csv`. `encoding/csv` quotes fields instead of escaping them, and its quoting rules do not match what a plain TSV reader (`cut`, spreadsheets in TSV mode) expects. The file is created with `os.Create`, which overwrites. Write and close errors map to exit code 2.

### Text report
One block per finding: `[SEVERITY] CHECK-ID  target` / `  title` / `  detail` / `  reference`, sorted with `sort.SliceStable` by severity descending, so equal severities keep check order. A summary line follows. No colors, because Windows consoles and log files would show raw escape codes.

### CI
- `.github/workflows/build.yml`: on push to `main` and on pull requests. Runs `go vet ./...`, `go test ./...` on ubuntu, then `go build` with `GOOS` = linux, freebsd, windows (amd64). `actions/setup-go` reads the version from `go.mod`.
- `.github/workflows/scorecard.yml`: OpenSSF Scorecard on push to `main`, weekly, and on `branch_protection_rule`. Uploads SARIF to the repo's Security tab (code scanning) and publishes the score (`publish_results: true`) for the README badge. The repository is public.
- `.github/dependabot.yml`: ecosystems `gomod` and `github-actions`, weekly.
- All third-party actions are pinned to full commit SHAs with a version comment. Scorecard's "Pinned-Dependencies" check requires that. Dependabot keeps the SHAs current.
- Workflow `permissions` default to `contents: read`. The Scorecard job additionally gets `security-events: write` and `id-token: write`.

## Risks / Trade-offs

- [`Target` grows with every new kind of input (credentials, timeouts)] → Fine for a handful of fields. Revisit if it passes about five.
- [With no checks registered, every run is clean] → The report states that no checks are registered yet, so an empty run does not look like a passed audit.
- [A FreeBSD build in CI only proves the code compiles, not that it runs] → Acceptable until checks use OS-specific code. File permission checks will need real per-OS tests later.
