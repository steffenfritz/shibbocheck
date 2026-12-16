# Spec Delta

## MODIFIED Requirements

### Requirement: Local mode
The tool SHALL provide a `local` subcommand that takes the IdP installation directory via `--idp-home` and runs all registered local checks against it. With `--update`, it SHALL refresh the Shibboleth release data before running the checks.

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
- **WHEN** the user runs `shibbocheck local --idp-home /opt/shibboleth-idp --update`
- **THEN** the tool fetches current release data before running the checks
