# Spec Delta

## ADDED Requirements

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
