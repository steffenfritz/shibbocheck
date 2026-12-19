# cli Specification

## Purpose

Defines how operators invoke shibbocheck: the local and remote modes, their arguments, and the exit codes that scripts and monitoring rely on.

## Requirements

### Requirement: Local mode
The tool SHALL provide a `local` subcommand that takes the IdP installation directory via `--idp-home` and runs all registered local checks against it. With `--fetch-data`, it SHALL download current release data for this run before running the checks. The optional flags `--java-home` and `--container-home` SHALL name the Java runtime and servlet container directories; a given path that does not exist or is not a directory SHALL be a usage error.

#### Scenario: Valid IdP home
- **WHEN** the user runs `shibbocheck local --idp-home /opt/shibboleth-idp` and the directory exists
- **THEN** the tool runs the local checks and prints the report

#### Scenario: Missing IdP home
- **WHEN** the user runs `shibbocheck local` without `--idp-home`
- **THEN** the tool prints a usage error to stderr and exits with code 2

#### Scenario: IdP home does not exist
- **WHEN** the user passes an `--idp-home` path that does not exist or is not a directory
- **THEN** the tool prints an error naming the path to stderr and exits with code 2

#### Scenario: Update requested
- **WHEN** the user runs `shibbocheck local --idp-home /opt/shibboleth-idp --fetch-data`
- **THEN** the tool downloads current release data before running the checks

#### Scenario: Old flag name
- **WHEN** the user runs `shibbocheck local --idp-home /opt/shibboleth-idp --update`
- **THEN** the tool prints a usage error for the unknown flag and exits with code 2

#### Scenario: Runtime paths given
- **WHEN** the user runs `shibbocheck local --idp-home /opt/shibboleth-idp --java-home /usr/lib/jvm/java-21 --container-home /opt/jetty-home`
- **THEN** the runtime check uses these directories instead of searching

#### Scenario: Runtime path does not exist
- **WHEN** `--container-home` names a path that does not exist
- **THEN** the tool prints an error naming the path to stderr and exits with code 2

### Requirement: Remote mode
The tool SHALL provide a `remote` subcommand that takes the IdP base URL via `--url` and runs all registered remote checks against it. Only `https` URLs SHALL be accepted.

#### Scenario: Valid URL
- **WHEN** the user runs `shibbocheck remote --url https://idp.example.org`
- **THEN** the tool runs the remote checks and prints the report

#### Scenario: Missing or invalid URL
- **WHEN** `--url` is missing, cannot be parsed, has no host, or uses a scheme other than `https`
- **THEN** the tool prints an error to stderr and exits with code 2

### Requirement: Usage errors
The tool SHALL print usage help to stderr and exit with code 2 when no subcommand, an unknown subcommand or an unknown flag is given.

#### Scenario: Unknown subcommand
- **WHEN** the user runs `shibbocheck scan`
- **THEN** the tool prints usage listing `local` and `remote` and exits with code 2

#### Scenario: No arguments
- **WHEN** the user runs `shibbocheck` without arguments
- **THEN** the tool prints usage and exits with code 2

### Requirement: Exit codes
The tool SHALL exit with 0 when no finding is above `info`, 1 when at least one finding is `low` or higher, and 2 when the tool itself fails.

#### Scenario: Only informational findings
- **WHEN** a run produces no findings, or only `info` findings
- **THEN** the exit code is 0

#### Scenario: Real finding
- **WHEN** a run produces at least one finding of severity `low`, `medium`, `high` or `critical`
- **THEN** the exit code is 1

#### Scenario: Tool failure wins
- **WHEN** the run fails, e.g. the TSV file cannot be written
- **THEN** the exit code is 2, regardless of findings

### Requirement: Version output
The tool SHALL provide a `version` subcommand and a `--version` flag that print `shibbocheck <version>` to stdout and exit with code 0. The version SHALL be the main module version recorded in the binary at build time; a binary built from a clean checkout of a release tag reports that tag. When no module version is recorded, the tool SHALL print `(devel)`.

#### Scenario: Release binary
- **WHEN** the user runs `shibbocheck version` with a binary built from tag `v1.0.0`
- **THEN** the tool prints `shibbocheck v1.0.0` and exits with code 0

#### Scenario: Flag form
- **WHEN** the user runs `shibbocheck --version`
- **THEN** the output and exit code are the same as for `shibbocheck version`

#### Scenario: Development build
- **WHEN** the binary carries no module version, e.g. under `go test`
- **THEN** the tool prints `shibbocheck (devel)` and exits with code 0
