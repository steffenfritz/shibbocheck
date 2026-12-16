# Proposal

## Why

Outdated IdP and plugin versions are the most direct path to known vulnerabilities. Shibboleth supports only the current release; IdP 5.3.0 alone fixed several advisories in December 2026, and plugin versions such as OIDC OP 4.3.3 are marked "Secadv" by Shibboleth. Shibboleth publishes this as machine-readable data (the same files `bin/plugin.sh` uses), so shibbocheck can compare installed versions against it. These are local checks 4 and 5 from CLAUDE.md, and the "Release data" section (embedded snapshot, `--update`, data date) becomes real.

## What Changes

- Embedded snapshot of Shibboleth's `idp-versions.properties` and `plugins.properties` (from `https://shibboleth.net/downloads/identity-provider/plugins/`) with its fetch date.
- `--update` for `local`: fetch both files over HTTPS before checking; on failure warn on stderr and fall back to the snapshot. The source and date of the data used are always printed to stderr.
- New local check `LOCAL-VER` (IdP version from `dist/idp.installed.version`, fallback `idp-core-<version>.jar`):
  - major version below 5 (end of life): `critical`
  - older than the current v5 release: `high`
  - version unknown to the data: `info`
  - embedded data older than 30 days: `info`
- New local check `LOCAL-PLUG` (plugin jars in `dist/plugin-webapp/WEB-INF/lib`, version from the jar manifest):
  - support level `Secadv` or `Withdrawn`: `high`
  - `OutOfDate`: `low`
  - installed IdP version outside the plugin's supported range: `medium`
  - plugin or version not in Shibboleth's index (third party): `info`
- `go generate ./internal/releasedata` refreshes the snapshot; a weekly GitHub workflow runs it and opens a PR with GitHub-signed commits. Required checks on that PR are started manually (close/reopen), as decided.

## Capabilities

### New Capabilities
- `release-data`: embedded Shibboleth version data, `--update`, data age and provenance.
- `local-versions`: IdP and plugin version rules.

### Modified Capabilities
- `cli`: `local` accepts `--update`.

## Impact

- New packages `internal/releasedata` (data, fetch, generator) and checks in `internal/checks`.
- First network access of the tool, only with `--update`; the default run stays offline.
- New workflow `.github/workflows/release-data.yml` and its third-party action, pinned by SHA.
- Still standard library only.
