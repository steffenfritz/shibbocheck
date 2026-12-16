# Tasks

## 1. Release data

- [x] 1.1 Add `internal/releasedata` with the embedded snapshot (`data/*.properties`, `data/fetched.txt` fetched now from shibboleth.net), `Data`, `Embedded()` and accessors (IdP versions, newest Current, plugin versions, support level, supported range) plus version comparison; verify with unit tests on the embedded data (5.3.0 Current, OIDC OP 4.3.3 Secadv, range 5.0.0–6.0.0) and on `5.3.0-SNAPSHOT`/non-numeric versions
- [x] 1.2 Add `Fetch(client)` with HTTPS-only redirects, 30 s timeout, 1 MiB limit and structural validation; verify with `httptest.NewTLSServer` tests for success, HTTP 500, oversized body, missing `net.shibboleth.idp.versions`, and a redirect to `http://`
- [x] 1.3 Add `gen/main.go` and the `//go:generate` directive; verify `go generate ./internal/releasedata` rewrites the files and that a failing fetch (unreachable `BaseURL` via env override) leaves them unchanged

## 2. Version checks

- [x] 2.1 Implement installed IdP version detection (version file, `idp-core` jar fallback, error naming both paths) and LOCAL-VER-001..004; verify with tests for 4.3.3 (critical only), 5.2.3 (high naming 5.3.0), 5.3.0 (none), an unlisted 5.9.0 (info), a jar-name fallback, no version source (error), and a 45-day-old embedded snapshot (004) vs. a downloaded one (none)
- [x] 2.2 Implement plugin discovery (zip, `plugin.properties`, manifest `Implementation-Version` wins) and LOCAL-PLUG-001..004; verify with tests building jars via `archive/zip` for OIDC OP 4.3.3 (high), an OutOfDate version (low), an IdP outside the range (medium), a third-party id (info), manifest-vs-properties version, and a missing plugin directory (none)

## 3. CLI and docs

- [x] 3.1 Add `--update` to `local`, set `Target.Release`, print the provenance line and the fallback warning; register `LOCAL-VER` and `LOCAL-PLUG`; verify with `run()` tests: provenance line on stderr, `--update` against a failing test server falls back with a warning (exit code unaffected), and update the existing end-to-end tests to write `dist/idp.installed.version`
- [x] 3.2 Update `README.md` (usage with `--update`, rule table, release data section, regeneration via `go generate`); verify the documented commands run against a generated IdP home

## 4. Workflow

- [x] 4.1 Add `.github/workflows/release-data.yml` (weekly + manual, minimal permissions, SHA-pinned `actions/checkout`, `actions/setup-go`, `peter-evans/create-pull-request` with `sign-commits: true`, date-only changes reverted); verify the YAML parses and the action SHAs resolve to tagged releases

## 5. Integration

- [x] 5.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; run the binary against the IdP 5.3.0 config with `dist/idp.installed.version = 5.3.0` (no VER finding above info) and `= 5.2.3` (LOCAL-VER-002); all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-version-checks`.
- After merge, start the workflow once via `workflow_dispatch` to confirm it runs.
