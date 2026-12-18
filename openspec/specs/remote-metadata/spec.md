# remote-metadata Specification

## Purpose

Checks the IdP's published metadata at /idp/shibboleth: whether it is served, whether its endpoints use TLS, and whether its certificates meet the DFN rules used in local mode.

## Requirements

### Requirement: Metadata retrieval
The check SHALL request `/idp/shibboleth`. A non-200 response, or a body that is not XML with an `EntityDescriptor` root element, SHALL produce an `info` finding (REMOTE-MD-001) that the metadata is not served, and no further metadata findings.

#### Scenario: Not served
- **WHEN** `/idp/shibboleth` returns `404`
- **THEN** an `info` finding is produced

### Requirement: Metadata certificates
Each distinct certificate in a `KeyDescriptor` of the metadata SHALL be evaluated with the local certificate rules (expiry, validity period, key size, Let's Encrypt, BSI hints) and the same severities, reported as `REMOTE-CERT-<nnn>` with the same number as the local rule. The target SHALL name the use (`signing`, `encryption` or both). The detail SHALL add the SHA-256 fingerprint and name the source file `idp-metadata.xml`.

#### Scenario: Expired signing certificate
- **WHEN** the metadata holds a signing certificate that expired yesterday
- **THEN** a `critical` REMOTE-CERT-002 finding is produced

#### Scenario: Source and fingerprint in the detail
- **WHEN** any REMOTE-CERT finding is produced
- **THEN** its detail contains the certificate's SHA-256 fingerprint, names `idp-metadata.xml`, and points to `idp.signing.cert`/`idp.encryption.cert` (`shibbocheck local`) and the DFN metadata administration for comparison

### Requirement: Plain HTTP endpoints
Each endpoint element with a `Location` or `ResponseLocation` attribute starting with `http://` SHALL produce a `medium` finding (REMOTE-MD-002) naming the element and location.

#### Scenario: HTTP SSO endpoint
- **WHEN** a `SingleSignOnService` has `Location="http://idp.example.org/idp/profile/SAML2/Redirect/SSO"`
- **THEN** a `medium` finding names `SingleSignOnService` and the location
