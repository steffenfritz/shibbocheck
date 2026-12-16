# local-certificates Specification

## Purpose

Checks the IdP's SAML signing and encryption certificates and private keys against the DFN-AAI certificate rules, with BSI TR-03116-4 deviations reported as hardening hints.

## Requirements

### Requirement: Credential discovery
The check SHALL read `idp.signing.key/cert`, `idp.encryption.key/cert` and, if set, `idp.encryption.key.2/cert.2` from `conf/idp.properties`, the files in `idp.additionalProperties` and, if `idp.searchForProperties` is true, other `conf/**/*.properties`. `%{idp.home}` SHALL be replaced. Unset properties SHALL fall back to `credentials/idp-signing.key|crt` and `credentials/idp-encryption.key|crt`.

#### Scenario: Paths from idp.properties
- **WHEN** `idp.signing.cert=%{idp.home}/credentials/my.crt`
- **THEN** the signing certificate is read from `<idp-home>/credentials/my.crt`

#### Scenario: Path from another property file
- **WHEN** `idp.searchForProperties = true` and `conf/authn/authn.properties` sets `idp.encryption.cert`, while `idp.properties` does not
- **THEN** the encryption certificate path comes from `conf/authn/authn.properties`

#### Scenario: idp.properties takes precedence
- **WHEN** `conf/idp.properties` and another property file both set `idp.signing.key`
- **THEN** the value from `conf/idp.properties` is used

#### Scenario: Missing idp.properties
- **WHEN** `conf/idp.properties` does not exist
- **THEN** the check fails with an error naming the file, and the run exits with code 2

#### Scenario: Unresolvable placeholder
- **WHEN** a path property contains a placeholder other than `%{idp.home}`
- **THEN** the check fails with an error naming the property

### Requirement: Unreadable files are errors
A configured certificate or key that exists but cannot be read SHALL make the check fail with an error that names the file and suggests running as root or as the IdP user. A configured certificate or key that does not exist SHALL produce a `high` finding.

#### Scenario: Run as unprivileged user
- **WHEN** the signing key is not readable by the current user
- **THEN** the run exits with code 2 and stderr names the key file

#### Scenario: Missing certificate
- **WHEN** the file named by `idp.encryption.cert` does not exist
- **THEN** a `high` finding names the missing file

### Requirement: Expiry
A certificate that has expired SHALL produce a `critical` finding. One expiring in less than 30 days SHALL produce `high`, in less than 90 days `medium`. The finding SHALL state the expiry date.

#### Scenario: Expired certificate
- **WHEN** the signing certificate's `notAfter` lies in the past
- **THEN** a `critical` finding states that DFN removes entities with expired certificates from the federation

#### Scenario: Expiring soon
- **WHEN** the certificate expires in 20 days
- **THEN** a `high` finding states the expiry date

#### Scenario: Valid long enough
- **WHEN** the certificate expires in 200 days
- **THEN** no expiry finding is produced

### Requirement: Validity period
A certificate whose validity period exceeds 1170 days (39 months) SHALL produce a `medium` finding.

#### Scenario: Ten-year self-signed certificate
- **WHEN** a self-signed certificate is valid for 3650 days
- **THEN** a `medium` finding states the 1170-day DFN maximum

### Requirement: RSA key length for self-signed certificates
A self-signed certificate (issuer equals subject) with an RSA key shorter than 3072 bits SHALL produce a `high` finding.

#### Scenario: Self-signed 2048-bit key
- **WHEN** the signing certificate is self-signed with a 2048-bit RSA key
- **THEN** a `high` finding states the DFN minimum of 3072 bits

### Requirement: Let's Encrypt issuer
A certificate issued by Let's Encrypt SHALL produce a `low` finding, because DFN strongly discourages its 90-day certificates for SAML.

#### Scenario: Let's Encrypt certificate
- **WHEN** the issuer organization is `Let's Encrypt`
- **THEN** a `low` finding is produced

### Requirement: PEM format
Each certificate and key file SHALL be PEM. The first line SHALL start with `-----BEGIN`, and no line SHALL end in whitespace. A DER file or a violation of these rules SHALL produce a `medium` finding.

#### Scenario: Comment before the PEM block
- **WHEN** a certificate file starts with a comment line
- **THEN** a `medium` finding states that the first line must start with `-----BEGIN`

#### Scenario: DER file
- **WHEN** the key file contains DER bytes instead of PEM
- **THEN** a `medium` finding states that DER is not supported

### Requirement: Encrypted key without password
An encrypted private key (PKCS#8 `ENCRYPTED PRIVATE KEY` or legacy `Proc-Type: 4,ENCRYPTED`) SHALL produce a `medium` finding unless `conf/credentials.xml` sets `privateKeyPassword` on a bean that references that key via `privateKeyResource` or `privateKey`. An encrypted key with a configured password SHALL produce no finding.

#### Scenario: Encrypted key without password
- **WHEN** the signing key is an encrypted PKCS#8 key and `credentials.xml` has no `privateKeyPassword` for it
- **THEN** a `medium` finding states that the IdP cannot load the key

#### Scenario: Encrypted key with password
- **WHEN** the bean loading the key sets `privateKeyPassword`
- **THEN** no finding is produced for the encryption

### Requirement: Key matches certificate
An unencrypted private key whose public key differs from its certificate's public key SHALL produce a `high` finding.

#### Scenario: Mismatched pair
- **WHEN** the signing key does not belong to the signing certificate
- **THEN** a `high` finding names both files

### Requirement: BSI hardening hints
The check SHALL produce `info` findings for an RSA key below 3072 bits on a non-self-signed certificate, an ECDSA key below 256 bits, and a certificate signed with RSA PKCS#1 v1.5, citing BSI TR-03116-4.

#### Scenario: CA-issued 2048-bit certificate
- **WHEN** a CA-issued certificate has a 2048-bit RSA key signed with `sha256WithRSAEncryption`
- **THEN** two `info` findings cite BSI TR-03116-4 and no `high` finding is produced

### Requirement: Shared key is not a finding
Using the same key and certificate for signing and encryption SHALL NOT produce a finding, and identical files SHALL be reported only once per rule.

#### Scenario: Same file for both purposes
- **WHEN** `idp.signing.cert` and `idp.encryption.cert` point to the same expired file
- **THEN** exactly one `critical` expiry finding is produced
