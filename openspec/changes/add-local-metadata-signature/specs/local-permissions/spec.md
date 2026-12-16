# Spec Delta

## MODIFIED Requirements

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
