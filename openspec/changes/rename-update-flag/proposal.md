# Proposal

## Why

`--update` suggests that shibbocheck updates something: the IdP, the binary, or its embedded data. It only fetches current version and end-of-life data for the current run and stores nothing. The provenance line after a download also names only the Shibboleth URL, although endoflife.date data is downloaded too.

## What Changes

- **BREAKING** `--update` is renamed to `--fetch-data`. There is no alias; no release has shipped the old name.
- All messages, finding texts and docs that mention `--update` use `--fetch-data`. The warning becomes `warning: --fetch-data failed: …`.
- After a successful download, the provenance line names both sources: `release data: https://shibboleth.net/downloads/identity-provider/plugins/ + https://endoflife.date/api/, fetched YYYY-MM-DD`.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `cli`: local mode takes `--fetch-data` instead of `--update`.
- `release-data`: online fetch triggered by `--fetch-data`; provenance names both download sources.
- `local-versions`: the unknown-version finding suggests `--fetch-data`.

## Impact

- `cmd/shibbocheck/run.go` and its tests, `internal/releasedata` (`Fetch` source string), finding texts in `internal/checks/versions.go`, README.
- Scripts or cron jobs using `--update` must switch to `--fetch-data`.
