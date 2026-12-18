# Tasks

## 1. Rename

- [x] 1.1 Rename `--update` to `--fetch-data` in `cmd/shibbocheck/run.go` (flag, usage, warning, `loadRelease`); verify with `run()` tests for `--fetch-data` (success and fallback warning) and `--update` as unknown flag (exit 2)
- [x] 1.2 Replace `--update` in finding texts (`internal/checks/versions.go`), the shortcut comment in `metadata.go` and the README; verify with `grep` that no `--update` remains outside archived changes

## 2. Provenance

- [x] 2.1 Set the downloaded `Source` to `BaseURL + " + " + EOLBaseURL` in `releasedata.Fetch`; verify with a test that the provenance line names both URLs

## 3. Integration

- [x] 3.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive rename-update-flag`.
