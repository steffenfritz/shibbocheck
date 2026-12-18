# local-versions Specification

## Purpose

Compares the installed Shibboleth IdP version and installed IdP plugins against Shibboleth's published support data, so outdated, end-of-life and known-vulnerable versions are reported.

## Requirements

### Requirement: Installed IdP version
The check SHALL read the IdP version from `dist/idp.installed.version` (property `idp.installed.version`). If that is missing, it SHALL use the version in the file name `dist/webapp/WEB-INF/lib/idp-core-<version>.jar`. If neither exists, the check SHALL fail with an error naming both paths.

#### Scenario: Version file
- **WHEN** `dist/idp.installed.version` contains `idp.installed.version = 5.2.3`
- **THEN** the installed version is 5.2.3

#### Scenario: Fallback to jar name
- **WHEN** the version file is missing and `dist/webapp/WEB-INF/lib/idp-core-5.3.0.jar` exists
- **THEN** the installed version is 5.3.0

#### Scenario: Version not determinable
- **WHEN** neither source exists
- **THEN** the run exits with code 2 and stderr names both paths

### Requirement: End-of-life major version
An installed IdP version with a major version below 5 SHALL produce a `critical` finding.

#### Scenario: IdP v4
- **WHEN** the installed version is 4.3.3
- **THEN** a `critical` finding states that IdP v4 is end of life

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

### Requirement: Installed plugins
The check SHALL find installed plugins as jars in `dist/plugin-webapp/WEB-INF/lib` that contain a `plugin.properties` with `plugin.id`. The plugin version SHALL be the jar manifest's `Implementation-Version`, falling back to `plugin.version`. A missing directory SHALL mean no plugins.

#### Scenario: Manifest wins
- **WHEN** a plugin jar's `plugin.properties` says `plugin.version = 2.3.0` and its manifest says `Implementation-Version: 2.3.2`
- **THEN** the installed plugin version is 2.3.2

### Requirement: Plugin support level
For an installed plugin version, support level `Secadv` or `Withdrawn` SHALL produce a `high` finding and `OutOfDate` a `low` finding. A listed version without a support level that is lower than the newest `Current` version SHALL count as `OutOfDate`.

#### Scenario: Security advisory
- **WHEN** `net.shibboleth.idp.plugin.oidc.op` 4.3.3 is installed and marked `Secadv`
- **THEN** a `high` finding names the plugin, version and the current version

#### Scenario: Out of date
- **WHEN** an installed plugin version is marked `OutOfDate`
- **THEN** a `low` finding is produced

### Requirement: Plugin compatibility
If the installed IdP version is below the plugin version's `idpVersionMin` or not below its `idpVersionMax` (exclusive), the check SHALL produce a `medium` finding.

#### Scenario: Plugin for another IdP major
- **WHEN** a plugin version requires IdP `>= 5.1.0` and the IdP is 5.0.0
- **THEN** a `medium` finding states the supported IdP range

### Requirement: Unknown plugins
A plugin whose id or version is not in the data SHALL produce an `info` finding that it could not be checked.

#### Scenario: Third-party plugin
- **WHEN** a jar declares `plugin.id = org.example.myplugin`
- **THEN** an `info` finding states that the plugin is not in Shibboleth's index
