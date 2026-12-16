# Proposal

## Why

The repository has requirements (CLAUDE.md) but no code. Every check planned for shibbocheck needs the same frame: a CLI with `local` and `remote` modes, one finding format, TSV export and exit codes that cron and monitoring can rely on. Building that frame first keeps each later check a small, testable addition.

## What Changes

- Go module `github.com/steffenfritz/shibbocheck` with a single binary `shibbocheck`.
- Subcommands `local` (flag `--idp-home`) and `remote` (flag `--url`), both with `--tsv <file>`.
- A finding model with fixed fields and five severities.
- Plain-text report on stdout, optional TSV export with a fixed column order.
- Exit codes: `0` clean, `1` findings of severity `low` or higher, `2` tool error.
- A check registry. Each mode runs its registered checks. This change ships no real checks.
- GitHub Actions: build and test on push to `main` and on pull requests, cross-compiled for Linux, FreeBSD and Windows. Also Dependabot and the OpenSSF Scorecard workflow.

Not in this change: real checks, embedded release data and `--update`, authenticated remote checks and `--user`. Each comes later as its own change.

## Capabilities

### New Capabilities
- `cli`: command line interface, i.e. subcommands, flags, argument validation and exit codes.
- `findings-report`: the finding data model, severity levels, stdout report and TSV export.

### Modified Capabilities
None.

## Impact

- New code under `cmd/shibbocheck/` and `internal/`.
- New `go.mod`. Standard library only, no external dependencies.
- New `.github/` workflows and Dependabot config.
