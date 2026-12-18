## MODIFIED Requirements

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
