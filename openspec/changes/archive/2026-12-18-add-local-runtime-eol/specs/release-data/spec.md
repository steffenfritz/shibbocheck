## MODIFIED Requirements

### Requirement: Embedded snapshot
The binary SHALL embed copies of Shibboleth's `idp-versions.properties` and `plugins.properties`, endoflife.date's `tomcat.json` and `eclipse-jetty.json`, and the date they were fetched, and SHALL use them when `--update` is not given.

#### Scenario: Offline run
- **WHEN** `shibbocheck local` runs without `--update` and without network access
- **THEN** the version and runtime checks use the embedded data

### Requirement: Online update
With `--update`, the tool SHALL fetch the two Shibboleth files over HTTPS from `https://shibboleth.net/downloads/identity-provider/plugins/` and the two endoflife.date files from `https://endoflife.date/api/`. If any download fails, times out, exceeds 1 MiB, or is invalid (no `net.shibboleth.idp.versions`, or an endoflife.date file that is not a JSON array of cycles), the tool SHALL print a warning to stderr and use the embedded snapshot instead.

#### Scenario: Update succeeds
- **WHEN** all four downloads succeed and are valid
- **THEN** the version and runtime checks use the downloaded data

#### Scenario: Update fails
- **WHEN** the server is unreachable
- **THEN** stderr shows a warning naming the failure, the embedded data is used, and the run does not exit with code 2 for this reason

#### Scenario: endoflife.date fails
- **WHEN** the Shibboleth files download but `https://endoflife.date/api/tomcat.json` returns HTTP 500
- **THEN** stderr shows a warning and the whole embedded snapshot is used

### Requirement: Snapshot regeneration
Running `go generate ./internal/releasedata` SHALL replace all four embedded files with fresh downloads and update the fetch date, using the same validation as `--update`. A failed download SHALL leave the existing files unchanged.

#### Scenario: Regenerate
- **WHEN** a maintainer runs `go generate ./internal/releasedata` with network access
- **THEN** the four data files and the date file are rewritten
