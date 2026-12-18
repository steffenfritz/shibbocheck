## MODIFIED Requirements

### Requirement: Outdated IdP release
An installed v5 version lower than the newest version with support level `Current` SHALL produce a `high` finding naming the current version.

#### Scenario: Behind current
- **WHEN** the installed version is 5.2.3 and 5.3.0 is `Current`
- **THEN** a `high` finding names 5.3.0

#### Scenario: Current
- **WHEN** the installed version is 5.3.0 and 5.3.0 is `Current`
- **THEN** no version finding is produced

#### Scenario: Unknown version
- **WHEN** the installed version is not listed in the data (e.g. newer than the snapshot)
- **THEN** an `info` finding suggests `--fetch-data`
