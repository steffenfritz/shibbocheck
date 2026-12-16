# local-logging Specification

## Purpose

Detects IdP logging settings that write personal data or clear-text assertions into log files, and log retention longer than the DFN data protection example.

## Requirements

### Requirement: Effective level resolution
The check SHALL determine logger levels from `conf/logback.xml` the way logback does. It loads `conf/idp.properties` when logback.xml references it via `<variable file>`, applies `<variable>` definitions in order, and resolves `${name}` and `${name:-default}`. A logger without a level SHALL inherit the root level.

#### Scenario: Level set in idp.properties
- **WHEN** logback.xml has `<logger name="PROTOCOL_MESSAGE" level="${idp.loglevel.messages}"/>` with variable default `INFO`, and `idp.properties` sets `idp.loglevel.messages = DEBUG`
- **THEN** the effective level of `PROTOCOL_MESSAGE` is DEBUG

#### Scenario: Level hard-coded in logback.xml
- **WHEN** logback.xml has `<logger name="PROTOCOL_MESSAGE" level="TRACE"/>`
- **THEN** the effective level is TRACE

#### Scenario: Missing logback.xml
- **WHEN** `conf/logback.xml` does not exist
- **THEN** the check fails with an error naming the file, and the run exits with code 2

### Requirement: Message and encryption loggers
If the effective level of `PROTOCOL_MESSAGE`, `org.opensaml.saml.saml2.encryption.Encrypter` or `org.opensaml.saml.saml2.encryption.Decrypter` is DEBUG, TRACE or ALL, the check SHALL produce a `high` finding per logger.

#### Scenario: Debugging left on
- **WHEN** `idp.loglevel.encryption = DEBUG`
- **THEN** two `high` findings report the Encrypter and Decrypter loggers and state that clear-text assertions are logged

#### Scenario: Shipped defaults
- **WHEN** logback.xml and idp.properties are the IdP 5.3.0 defaults
- **THEN** no level finding is produced

### Requirement: General debug logging
If the effective level of `net.shibboleth.idp`, `org.opensaml.saml` or the root logger is DEBUG, TRACE or ALL, the check SHALL produce a `low` finding per logger.

#### Scenario: IdP logger on DEBUG
- **WHEN** `idp.loglevel.idp = DEBUG`
- **THEN** one `low` finding reports `net.shibboleth.idp`

### Requirement: Log retention
If the resolved `idp.loghistory` is an integer greater than 7, the check SHALL produce an `info` finding citing the DFN example of 7 days for data protection. A non-numeric value SHALL be ignored.

#### Scenario: Shipped default retention
- **WHEN** `idp.loghistory` resolves to the default 180
- **THEN** an `info` finding states 180 days and the DFN example of 7 days

#### Scenario: DFN retention
- **WHEN** logback.xml sets `<variable name="idp.loghistory" value="7"/>`
- **THEN** no retention finding is produced
