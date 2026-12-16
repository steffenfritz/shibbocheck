# local-permissions Specification

## Purpose

Detects IdP secrets (private keys, sealer keystore, secrets.properties, credentials.xml) that other users on the host can read or modify, measured against the DFN recommendation for key files.

## Requirements

### Requirement: Files covered
The permission check SHALL examine the private keys configured in `idp.properties` (`idp.signing.key`, `idp.encryption.key`, `idp.encryption.key.2` if set), the `credentials/` directory, and every regular file directly inside it except public files (`*.crt`, `sealer.kver`, and files whose only PEM blocks are certificates). `conf/credentials.xml` SHALL be examined only if it contains a `privateKeyPassword`. Missing files SHALL be skipped without a finding.

#### Scenario: Default layout
- **WHEN** the IdP home has `credentials/idp-signing.key`, `credentials/sealer.jks` and `credentials/secrets.properties`
- **THEN** all three files and the `credentials/` directory are examined

#### Scenario: Public files are ignored
- **WHEN** `credentials/idp-signing.crt` and `credentials/sealer.kver` have mode `0644`
- **THEN** no finding is produced for them

#### Scenario: Certificate-only PEM file is public
- **WHEN** `credentials/dfn-aai.pem` contains only a `CERTIFICATE` PEM block and has mode `0644`
- **THEN** no finding is produced for it

#### Scenario: PEM file with a private key stays covered
- **WHEN** `credentials/combined.pem` contains a certificate and a `PRIVATE KEY` block and has mode `0644`
- **THEN** a `high` finding reports it

#### Scenario: credentials.xml with a key password
- **WHEN** `conf/credentials.xml` contains `privateKeyPassword` and has mode `0644`
- **THEN** a `high` finding reports `conf/credentials.xml`

#### Scenario: Key outside the IdP home
- **WHEN** `idp.signing.key` points to `/etc/ssl/private/idp.key`
- **THEN** that file is examined as well

### Requirement: Readable by others
A covered file that is readable by "others" (mode bit `o+r`) SHALL produce a `high` finding naming the path and its mode.

#### Scenario: World-readable key
- **WHEN** the signing key has mode `0644`
- **THEN** a `high` finding reports the key path and mode `0644`

#### Scenario: Group-readable key is fine
- **WHEN** the signing key has mode `0640`
- **THEN** no finding about readability is produced

### Requirement: Writable by group or others
A covered file or the `credentials/` directory that is writable by group or others SHALL produce a `high` finding.

#### Scenario: Group-writable directory
- **WHEN** `credentials/` has mode `0775`
- **THEN** a `high` finding reports the directory

### Requirement: DFN reference layout
A private key file that is not owned by root or whose mode is not exactly `0640` SHALL produce an `info` finding that names the DFN example `root:ssl-cert 0640`. This finding SHALL be suppressed when a `high` permission finding already exists for the same file.

#### Scenario: Key owned by the servlet user
- **WHEN** the signing key is owned by `jetty` with mode `0600`
- **THEN** an `info` finding mentions the DFN example and no `high` finding is produced

### Requirement: Windows is not tested
On Windows, the permission check SHALL produce a single `info` finding stating that file permissions were not tested, and SHALL NOT report any permission as passed.

#### Scenario: Run on Windows
- **WHEN** `shibbocheck local` runs on Windows
- **THEN** one `info` finding says permissions were not tested on Windows
