# local-encryption Specification

## Purpose

Checks that the IdP encrypts assertions with AES-GCM as DFN recommends, lists per-SP CBC exceptions, and checks that metadata algorithm overrides run after signature validation.

## Requirements

### Requirement: Global encryption configuration
The check SHALL read `idp.encryption.config` from the IdP properties (same loading rules as for credential paths). The value `shibboleth.EncryptionConfiguration.CBC` SHALL produce a `medium` finding. A missing property SHALL produce a `low` finding asking to set GCM explicitly. Any value other than GCM or CBC SHALL produce an `info` finding that the custom configuration is not evaluated.

#### Scenario: GCM configured
- **WHEN** `idp.encryption.config = shibboleth.EncryptionConfiguration.GCM`
- **THEN** no global encryption finding is produced

#### Scenario: CBC configured
- **WHEN** `idp.encryption.config = shibboleth.EncryptionConfiguration.CBC`
- **THEN** a `medium` finding states that DFN no longer considers AES-CBC secure

#### Scenario: Not configured
- **WHEN** no property file sets `idp.encryption.config`
- **THEN** a `low` finding asks to set `shibboleth.EncryptionConfiguration.GCM` explicitly

### Requirement: Per-SP CBC overrides
Each `RelyingPartyByName` or `RelyingPartyByTag` bean in `conf/relying-party.xml` that references `shibboleth.SecurityConfiguration.CBC` SHALL produce one `info` finding listing its relying party IDs or tag values. A reference outside such a bean SHALL produce a `medium` finding, because it applies to all SPs.

#### Scenario: CBC exception for one SP
- **WHEN** a `RelyingPartyByName` bean with `c:relyingPartyIds="https://sp.example.org"` sets `p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC"` on its profiles
- **THEN** one `info` finding names `https://sp.example.org`

#### Scenario: DFN category exception
- **WHEN** a `RelyingPartyByTag` bean selects `http://aai.dfn.de/category/no-aes-gcm-support` and references the CBC configuration
- **THEN** one `info` finding names the tag value

#### Scenario: CBC on the default relying party
- **WHEN** the `shibboleth.DefaultRelyingParty` bean references `shibboleth.SecurityConfiguration.CBC`
- **THEN** a `medium` finding states that CBC applies to all SPs

#### Scenario: No relying-party.xml
- **WHEN** `conf/relying-party.xml` does not exist
- **THEN** no override finding is produced

### Requirement: Metadata CBC exceptions
Each `MetadataFilter` of type `Algorithm` in `conf/metadata-providers.xml` that contains an `EncryptionMethod` with a CBC algorithm (URI ending in `-cbc`) SHALL produce one `info` finding (`LOCAL-ENC-003`) listing its `Entity` values.

#### Scenario: DFN Algorithm filter with CBC
- **WHEN** an `Algorithm` filter sets `http://www.w3.org/2001/04/xmlenc#aes128-cbc` for `https://sp1.example.org` and `https://sp2.example.org`
- **THEN** one `info` finding names both entity IDs

#### Scenario: Algorithm filter with GCM
- **WHEN** an `Algorithm` filter sets `http://www.w3.org/2009/xmlenc11#aes128-gcm`
- **THEN** no exception finding is produced

### Requirement: Algorithm filter order
Within a `MetadataProvider` in `conf/metadata-providers.xml`, a `MetadataFilter` of type `Algorithm` placed before a `MetadataFilter` of type `SignatureValidation` SHALL produce a `medium` finding naming the provider.

#### Scenario: Wrong order
- **WHEN** a provider lists the `Algorithm` filter first and the `SignatureValidation` filter second
- **THEN** a `medium` finding states that DFN requires signature validation before the algorithm filter

#### Scenario: Correct order
- **WHEN** the `SignatureValidation` filter comes first
- **THEN** no order finding is produced
