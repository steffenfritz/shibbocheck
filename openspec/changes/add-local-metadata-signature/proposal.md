# Proposal

## Why

An IdP trusts every SP that appears in the metadata it loads. Without signature validation, anyone who can tamper with the download (DFN serves metadata over plain HTTP) can inject SPs and receive user attributes. DFN requires the signature to be validated with its metadata signing certificate. That certificate was replaced in January 2026, so IdPs still using the old file can no longer validate current DFN metadata. This is local check 6 from CLAUDE.md.

## What Changes

- New local check `LOCAL-META` on `conf/metadata-providers.xml`:
  - remote (HTTP) metadata provider without a `SignatureValidation` filter: `high`
  - local file provider without a `SignatureValidation` filter: `info`
  - `SignatureValidation` with `requireSignedRoot="false"`: `medium`
  - certificate file of a `SignatureValidation` filter missing: `high`
  - DFN-AAI provider whose certificate is not the current DFN metadata signing certificate (SHA-256 fingerprint check): `high`
  - no DFN-AAI metadata provider configured: `info`
- The current DFN fingerprint is a constant in the code, with source and validity in a comment.
- The check is added to the local check list.

## Capabilities

### New Capabilities
- `local-metadata`: rules for signature validation of the metadata the IdP loads.

### Modified Capabilities
- `local-permissions`: files in `credentials/` that contain only PEM certificates count as public. Without this, the DFN metadata certificate (`dfn-aai.pem`) or Shibboleth's `metaroot.pem` with mode `0644` triggers a false `high` LOCAL-PERM-001. Found while verifying this change.

`local-encryption` keeps its `Algorithm` filter rules unchanged.

## Impact

- New code in `internal/checks/`, reusing `scanXML` and `filterType`.
- When DFN rotates the signing certificate, the constant must be updated and a release made. Otherwise every DFN IdP gets a false `high`.
- Still standard library only.
