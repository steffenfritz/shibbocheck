# Design

## Context

See proposal.md for motivation and the three delta specs for behavior. Verified on 2026-12-16:

- `https://shibboleth.net/downloads/identity-provider/plugins/idp-versions.properties`: `net.shibboleth.idp.versions = 4.3.0 … 5.3.0`, `net.shibboleth.idp.supportLevel.5.3.0 = Current`, `…supportLevel.4.3.3 = OutOfDate`. No support level for the other versions.
- `…/plugins/plugins.properties`: `<id>.versions = …`, `<id>.idpVersionMin.<v>` (inclusive), `<id>.idpVersionMax.<v>` (exclusive), `<id>.supportLevel.<v>` ∈ {Current, OutOfDate, Secadv, Withdrawn}. The IdP's own `PluginInstallerCLI` uses this URL as its default.
- The IdP 5.3.0 installer (`V5Install`, `CurrentInstallState`) writes `dist/idp.installed.version` with property `idp.installed.version`. `CopyDistribution` copies the distribution to `dist/`, so `dist/webapp/WEB-INF/lib/idp-core-<v>.jar` exists. Plugin files go to `dist/plugin-webapp/`.
- TOTP plugin 2.3.2: its jar contains `net/shibboleth/idp/plugin/authn/totp/plugin.properties` with `plugin.id` and `plugin.version = 2.3.0` ("Only used when package manifest is not available"). The manifest says `Implementation-Version: 2.3.2`. So the manifest wins.

## Goals / Non-Goals

**Goals:**
- Offline by default, current data on request, visible provenance.
- Version rules that use Shibboleth's own support levels instead of re-deriving advisories.

**Non-Goals:**
- Parsing advisory texts or release notes.
- Java, Jetty or Tomcat versions (local check 9, separate change).
- Moving the DFN metadata fingerprint into the release data. It stays as a constant for now.
- Remote version detection.

## Decisions

### Package `internal/releasedata`
```
data/idp-versions.properties   embedded (go:embed)
data/plugins.properties        embedded
data/fetched.txt               YYYY-MM-DD
releasedata.go                 type Data, Embedded(), Fetch(client), accessors; //go:generate go run ./gen
gen/main.go                    calls Fetch, writes data/ (only after both downloads validate)
```
`Data` holds the two parsed property maps (reusing `idp.ParseProperties`), `Source` ("embedded" or the base URL) and `Fetched` (date). The accessors are `IdPVersions()`, `IdPCurrent()` (the highest version with support level Current, else the highest listed), `Plugin(id) (versions)`, `PluginSupport(id, v)` and `PluginRange(id, v)`. Alternative: our own JSON format. Rejected, because it adds a conversion step that can drift from Shibboleth's format.

### Fetch
- `var BaseURL = "https://shibboleth.net/downloads/identity-provider/plugins/"`, overridable in tests.
- `http.Client{Timeout: 30 * time.Second}`. `CheckRedirect` rejects non-HTTPS targets.
- Status must be 200. The body is read through `io.LimitReader(…, 1<<20+1)`, and anything over 1 MiB is an error.
- Validation is the trust boundary: `idp-versions.properties` must contain the key `net.shibboleth.idp.versions`, and `plugins.properties` must have at least one `*.versions` key. Partial results are never used.
- Tests use `httptest.NewTLSServer` with its client.

### CLI wiring
`checks.Target` gets `Release *releasedata.Data`. `run()` sets it for `local`. It starts from `Embedded()`, and with `--update` it calls `Fetch`. On error it prints `warning: --update failed: …; using embedded release data` and continues. It then always prints `release data: <embedded|URL>, fetched <date>` to stderr. stdout and TSV stay unchanged, so the `findings-report` spec does not change.

### Version comparison
Versions are split on `.` into ints after cutting any `-suffix`. Missing parts count as 0. A non-numeric part makes the version "unknown" (rule 003/004 info), never a false "outdated".

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-VER-001 | critical | IdP major < 5 (end of life) |
| LOCAL-VER-002 | high | IdP v5 older than the newest Current |
| LOCAL-VER-003 | info | IdP version not in the data |
| LOCAL-VER-004 | info | embedded data older than 30 days |
| LOCAL-PLUG-001 | high | plugin version Secadv or Withdrawn |
| LOCAL-PLUG-002 | low | plugin version OutOfDate (explicit, or no level and lower than the newest Current) |
| LOCAL-PLUG-003 | medium | IdP version outside the plugin version's [min, max) |
| LOCAL-PLUG-004 | info | plugin id or version not in the data |

LOCAL-VER-001 replaces all further IdP rules for v4, as CLAUDE.md says ("no further version-specific checks"). LOCAL-PLUG needs the IdP version only for 003. If the IdP version cannot be determined, LOCAL-VER already fails the run, and LOCAL-PLUG skips 003.

References: the IdP release notes page for VER, the IdP5 PluginInstallation page for PLUG.

### Plugin discovery
Each `*.jar` in `dist/plugin-webapp/WEB-INF/lib` is opened with `archive/zip`. A jar with an entry ending in `/plugin.properties` that has `plugin.id` is a plugin jar. The version is the manifest's `Implementation-Version` (parsed from `META-INF/MANIFEST.MF` lines), else `plugin.version`. Dependency jars without `plugin.properties` are ignored. If several jars declare the same id, it is reported once.

### Weekly workflow
`.github/workflows/release-data.yml` runs on a weekly cron and on `workflow_dispatch`, with permissions `contents: write` and `pull-requests: write`. It runs `go generate ./internal/releasedata`. If either `.properties` file changed, `peter-evans/create-pull-request` (SHA-pinned, `sign-commits: true`, branch `chore/release-data`) opens or updates a PR whose body says to close and reopen it to start the required checks. A change that only touches `fetched.txt` is reverted before that step, so there is no weekly date-only PR.

Trade-off: the embedded date then advances only when content changes or a maintainer regenerates. That can trigger LOCAL-VER-004 although the data is current. The finding text says "data from <date>; use --update", which is harmless, and `--update` resolves it.

## Risks / Trade-offs

- [The version file is missing on installs not done with the official installer] → Fallback to the `idp-core` jar name, else a clear error (exit 2) instead of a silent pass.
- [`supportLevel` semantics change upstream] → Unknown levels are treated like no level (OutOfDate only if lower than Current), never as a pass.
- [Network data is untrusted input] → HTTPS only, size limit, structural validation, fallback to the embedded data. The data only drives findings and is never executed.
- [A PR from `GITHUB_TOKEN` does not start CI] → As decided, checks are started manually via close/reopen. The PR body says so.
