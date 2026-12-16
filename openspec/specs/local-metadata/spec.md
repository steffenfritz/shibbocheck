# local-metadata Specification

## Purpose

Checks that every metadata source the IdP loads is protected by signature validation, and that DFN-AAI metadata is validated with the current DFN metadata signing certificate.

## Requirements

### Requirement: Providers examined
The check SHALL examine every `MetadataProvider` in `conf/metadata-providers.xml` except `ChainingMetadataProvider` containers. A provider is remote if its type contains `HTTP`, otherwise local. A `SignatureValidation` filter counts if it appears anywhere inside the provider, including inside a `Chaining` filter. A missing file SHALL produce no findings.

#### Scenario: Filter inside a Chaining filter
- **WHEN** a remote provider's only `SignatureValidation` filter is nested in a `MetadataFilter` of type `Chaining`
- **THEN** the provider counts as signature-validated

#### Scenario: Commented-out provider
- **WHEN** a provider exists only inside an XML comment
- **THEN** it is not examined

### Requirement: Remote provider without signature validation
A remote provider without a `SignatureValidation` filter SHALL produce a `high` finding naming the provider id and its `metadataURL`.

#### Scenario: Unsigned HTTP metadata
- **WHEN** a `FileBackedHTTPMetadataProvider` loads `http://www.aai.dfn.de/metadata/dfn-aai-sp-metadata.xml` without a `SignatureValidation` filter
- **THEN** a `high` finding states that injected SPs would be trusted

### Requirement: Local provider without signature validation
A local provider without a `SignatureValidation` filter SHALL produce an `info` finding naming the provider id.

#### Scenario: Local SP metadata file
- **WHEN** a `FilesystemMetadataProvider` loads a local file without a filter
- **THEN** an `info` finding states that the file's content is not signature-checked

### Requirement: Signed root required
A `SignatureValidation` filter with `requireSignedRoot="false"` SHALL produce a `medium` finding.

#### Scenario: Unsigned root allowed
- **WHEN** the DFN provider's filter sets `requireSignedRoot="false"`
- **THEN** a `medium` finding names the provider

### Requirement: Certificate file present
A `SignatureValidation` filter whose `certificateFile` (after replacing `%{name}` placeholders with IdP properties) does not exist SHALL produce a `high` finding naming the path. An unreadable file SHALL make the check fail with an error.

#### Scenario: Certificate file missing
- **WHEN** `certificateFile="/etc/ssl/aai/dfn-aai.pem"` does not exist
- **THEN** a `high` finding names `/etc/ssl/aai/dfn-aai.pem`

### Requirement: Current DFN signing certificate
For a provider whose `metadataURL` points to `aai.dfn.de`, each `SignatureValidation` certificate SHALL match the current DFN metadata signing certificate by SHA-256 fingerprint. A mismatch, or a file that is not a parsable PEM certificate, SHALL produce a `high` finding stating the expected and the found fingerprint.

#### Scenario: Current certificate
- **WHEN** the configured file contains the DFN certificate with fingerprint `6E:FE:08:72:…:3A:A1`
- **THEN** no fingerprint finding is produced

#### Scenario: Outdated certificate
- **WHEN** the configured file contains a different certificate
- **THEN** a `high` finding states that DFN metadata cannot be validated with it

### Requirement: DFN metadata loaded
If no provider's `metadataURL` points to `aai.dfn.de`, the check SHALL produce an `info` finding that no DFN-AAI metadata is configured.

#### Scenario: Only local metadata
- **WHEN** `metadata-providers.xml` configures only local providers
- **THEN** an `info` finding states that no DFN-AAI metadata source was found
