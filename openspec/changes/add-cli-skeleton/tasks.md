# Tasks

## 1. Module setup

- [x] 1.1 Create `go.mod` for `github.com/steffenfritz/shibbocheck` with the installed Go version and verify `go mod tidy` leaves no `require` lines

## 2. Finding model and report

- [x] 2.1 Add `internal/finding` with `Finding`, the ordered `Severity` type and `String()`; verify with a unit test of order and names
- [x] 2.2 Add the text report (sorted by severity, summary line, "no findings" and "no checks run" messages); verify with unit tests for each scenario in `specs/findings-report`
- [x] 2.3 Add the TSV writer with header and escaping of `\t \r \n \\`; verify with unit tests for export with and without findings and for multi-line values staying on one row
- [x] 2.4 Add the exit-code function (0 / 1, with tool errors handled by the caller); verify with a table test over severities

## 3. Check registry

- [x] 3.1 Add `internal/checks` with `Target`, `Check` and empty `Local` and `Remote` lists, plus a runner that continues after a check error and returns all findings and errors; verify with a unit test using two fake checks, one failing

## 4. CLI

- [x] 4.1 Add `cmd/shibbocheck` with `main` and `run(args, stdout, stderr) int` dispatching `local` and `remote`; verify `go build ./...` succeeds
- [x] 4.2 Implement `local --idp-home` validation (missing, not existing, not a directory); verify with table tests in `run_test.go` against `t.TempDir()`
- [x] 4.3 Implement `remote --url` validation (missing, unparsable, no host, non-https); verify with table tests
- [x] 4.4 Implement usage errors for no args, unknown subcommand, unknown flag and leftover positional args; verify each returns 2 and prints usage to stderr
- [x] 4.5 Wire `--tsv` and exit codes, including exit 2 when the TSV file cannot be written or a check fails; verify with tests that inject fake checks
- [x] 4.6 Update `README.md` with usage, exit codes and TSV columns; verify the documented commands run as written against a temp directory

## 5. CI

- [x] 5.1 Add `.github/workflows/build.yml` (vet, test, cross-build linux/freebsd/windows) with SHA-pinned actions and `contents: read`; verify it with a local cross-build `GOOS=freebsd go build ./...` and `GOOS=windows go build ./...`
- [x] 5.2 Add `.github/workflows/scorecard.yml` with SHA-pinned actions, minimal permissions, SARIF upload and `publish_results: true`, and add the Scorecard badge to `README.md`; verify the YAML parses and the action SHAs resolve to tagged releases
- [x] 5.3 Add `.github/dependabot.yml` for `gomod` and `github-actions`; verify the YAML parses

## 6. Integration

- [x] 6.1 Run `go vet ./...` and `go test ./...` and confirm both pass; run the built binary for `local`, `remote` and an error case and check the exit codes match the spec

## Workflow follow-up

- After review, archive the change with `openspec archive add-cli-skeleton` so `cli` and `findings-report` become main specs.
