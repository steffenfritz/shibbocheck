# Design

## Context

`internal/checks/encryption.go` already scans `metadata-providers.xml` (`scanXML`, `filterType`) for the `Algorithm` filter. See proposal.md for motivation and specs/local-metadata for the rules.

Verified sources:
- https://doku.tid.dfn.de/de:shibidp:config-metadata: DFN providers are `FileBackedHTTPMetadataProvider` with `metadataURL="http://www.aai.dfn.de/metadata/dfn-aai-sp-metadata.xml"` (and `-test-`). The filter is `<MetadataFilter xsi:type="SignatureValidation" requireSignedRoot="true" certificateFile="/etc/ssl/aai/dfn-aai.pem"/>`.
- https://doku.tid.dfn.de/de:metadata: the signature "muss" be validated. HTTPS is supported but not enforced. The certificate is at https://www.aai.dfn.de/metadata/dfn-aai.pem with SHA-256 `6E:FE:08:72:C3:C2:49:77:AF:67:31:F3:AC:30:F7:17:17:03:EF:FA:BB:6C:88:14:97:B3:E1:A5:DD:A5:3A:A1`.
- I downloaded the file on 2026-12-16 and computed the same SHA-256. Subject `CN=GRP: DFN-AAI Metadatasigner`, valid from 2026-01-27 to 2031-01-26.
- The shipped IdP 5.3.0 `metadata-providers.xml` has only commented-out examples, and its comment says "You *MUST* provide the SignatureValidationFilter".

## Goals / Non-Goals

**Goals:**
- Catch unsigned remote metadata and an outdated DFN trust anchor.

**Non-Goals:**
- HTTPS for `metadataURL`. DFN explicitly does not require it.
- `RequiredValidUntil`, `EntityRole` or `maxRefreshDelay` settings. DFN does not require them.
- Trust engines configured via `trustEngineRef` or inline `<security:TrustEngine>`. Only `certificateFile` is evaluated. A filter without `certificateFile` counts as present, without a fingerprint check.
- Downloading anything at check time. The local check stays offline.

## Decisions

### Scan
One token pass with `scanXML`. A `MetadataProvider` start whose `filterType` is not `ChainingMetadataProvider` opens a provider record: id, type, `metadataURL`. While a provider is open, every `MetadataFilter` of type `SignatureValidation` at any depth adds a filter record (`certificateFile`, `requireSignedRoot`). On the provider's end the rules are evaluated. Non-chaining providers do not nest, so a single "current provider" variable is enough.

Remote means `strings.Contains(type, "HTTP")`, which covers `FileBackedHTTPMetadataProvider`, `HTTPMetadataProvider` and `DynamicHTTPMetadataProvider`. DFN means `strings.Contains(metadataURL, "aai.dfn.de")`. Shortcut: an MDQ provider configured with `<MetadataQueryProtocol>` instead of `metadataURL` is not recognized as DFN. Upgrade when DFN offers MDQ.

A missing `metadata-providers.xml` produces no findings at all, including no LOCAL-META-006. Without the file, the IdP has no metadata configuration to judge.

### Placeholders
`certificateFile` may use `%{idp.home}` or other properties. Every `%{name}` is replaced from `idp.LoadProperties` (plus `idp.home`). An unknown placeholder is left as is, so the file is reported missing with the literal path, which shows the user why.

### Fingerprint constant
```go
// Current DFN-AAI metadata signing certificate, https://doku.tid.dfn.de/de:metadata,
// CN=GRP: DFN-AAI Metadatasigner, valid 2026-01-27 to 2031-01-26, verified 2026-12-16.
const dfnMetadataSHA256 = "6EFE0872C3C24977AF6731F3AC30F7171703EFFABB6C881497B3E1A5DDA53AA1"
```
Compared with the hex `sha256` of the certificate's DER, upper case, no colons. Shortcut: when DFN rotates the certificate, this constant needs an update and a release. Moving it into the embedded release data with `--update` is planned in CLAUDE.md.

### Public PEM files in credentials/ (local-permissions fix)
`permTargets` reads each non-`.crt` file in `credentials/` that contains `-----BEGIN`. If every PEM block is of type `CERTIFICATE`, the file is skipped. Any other block type (`PRIVATE KEY`, `RSA PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, …) keeps it covered. Files without PEM content (keystores, properties) are still covered. A read error keeps the file covered: the permission check works on `os.Stat` and must not fail just because the content is unreadable. Deciding by content rather than by `.pem` extension keeps combined key+cert PEM files protected.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-META-001 | high | remote provider without `SignatureValidation` |
| LOCAL-META-002 | info | local provider without `SignatureValidation` |
| LOCAL-META-003 | medium | `requireSignedRoot="false"` |
| LOCAL-META-004 | high | `certificateFile` missing |
| LOCAL-META-005 | high | DFN provider certificate is not the current DFN signing certificate |
| LOCAL-META-006 | info | no DFN-AAI metadata provider configured |

References: `de:metadata` for 001, 004, 005 and 006, `de:shibidp:config-metadata` for 002 and 003.

### Tests
The DFN provider XML from the DFN page, verbatim, as a string constant. Certificates come from `testidp`. For the "current certificate" case, the test temporarily replaces the expected fingerprint with that of a generated certificate (package-level `var`), so the real DFN certificate does not need to be committed.

## Risks / Trade-offs

- [DFN rotates the signing certificate] → Every DFN IdP gets a false LOCAL-META-005 until the tool is updated. The finding text names the expected fingerprint and the DFN page, so users can verify it themselves.
- [MDQ or trust-engine setups are not fully evaluated] → They count as signature-validated when a `SignatureValidation` filter is present. They never get a false `high`, but they may get a missed one.
