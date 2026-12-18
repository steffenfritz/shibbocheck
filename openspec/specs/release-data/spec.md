# release-data Specification

## Purpose

Provides the Shibboleth version and plugin support data and the endoflife.date Tomcat and Jetty release cycles the version and runtime checks compare against, works offline from an embedded snapshot, and makes the age and source of the data visible.

## Requirements

### Requirement: Embedded snapshot
The binary SHALL embed copies of Shibboleth's `idp-versions.properties` and `plugins.properties`, endoflife.date's `tomcat.json` and `eclipse-jetty.json`, and the date they were fetched, and SHALL use them when `--fetch-data` is not given.

#### Scenario: Offline run
- **WHEN** `shibbocheck local` runs without `--fetch-data` and without network access
- **THEN** the version and runtime checks use the embedded data

### Requirement: Online update
With `--fetch-data`, the tool SHALL fetch the two Shibboleth files over HTTPS from `https://shibboleth.net/downloads/identity-provider/plugins/` and the two endoflife.date files from `https://endoflife.date/api/`, for the current run only. If any download fails, times out, exceeds 1 MiB, or is invalid (no `net.shibboleth.idp.versions`, or an endoflife.date file that is not a JSON array of cycles), the tool SHALL print a warning to stderr and use the embedded snapshot instead.

#### Scenario: Update succeeds
- **WHEN** all four downloads succeed and are valid
- **THEN** the version and runtime checks use the downloaded data

#### Scenario: Update fails
- **WHEN** the server is unreachable
- **THEN** stderr shows a warning starting with `warning: --fetch-data failed:`, the embedded data is used, and the run does not exit with code 2 for this reason

#### Scenario: endoflife.date fails
- **WHEN** the Shibboleth files download but `https://endoflife.date/api/tomcat.json` returns HTTP 500
- **THEN** stderr shows a warning and the whole embedded snapshot is used

### Requirement: Data provenance
Each local run SHALL print one line to stderr stating whether embedded or downloaded release data is used and its date. For downloaded data, the line SHALL name both the Shibboleth and the endoflife.date base URL.

#### Scenario: Embedded data
- **WHEN** a local run uses the embedded snapshot fetched on 2026-12-16
- **THEN** stderr contains `release data: embedded, fetched 2026-12-16`

#### Scenario: Downloaded data
- **WHEN** `--fetch-data` succeeded on 2026-12-18
- **THEN** stderr contains `release data: https://shibboleth.net/downloads/identity-provider/plugins/ + https://endoflife.date/api/, fetched 2026-12-18`

### Requirement: Data age
If the embedded snapshot used for a run is older than 30 days, the run SHALL produce an `info` finding suggesting `--fetch-data`.

#### Scenario: Stale snapshot
- **WHEN** the embedded snapshot is 45 days old and `--fetch-data` is not given
- **THEN** an `info` finding states the data date and suggests `--fetch-data`

#### Scenario: Fresh download
- **WHEN** `--fetch-data` succeeded
- **THEN** no data-age finding is produced

### Requirement: Snapshot regeneration
Running `go generate ./internal/releasedata` SHALL replace all four embedded files with fresh downloads and update the fetch date, using the same validation as `--fetch-data`. A failed download SHALL leave the existing files unchanged.

#### Scenario: Regenerate
- **WHEN** a maintainer runs `go generate ./internal/releasedata` with network access
- **THEN** the four data files and the date file are rewritten
