# Proposal

## Why

Two common misconfigurations put personal data at risk without anyone noticing. First, DEBUG logging of SAML messages or of the encrypter/decrypter writes assertions with user attributes in clear text into the IdP logs. Second, assertion encryption with AES-CBC, which DFN no longer considers secure. It often stays in place after upgrades from IdP v3. These are local checks 3 and 10 from CLAUDE.md.

## What Changes

- New local check `LOCAL-LOG`. It resolves the effective log levels from `conf/logback.xml` and `conf/idp.properties` the way logback does, and reports:
  - DEBUG, TRACE or ALL on the message or encryption loggers: `high`
  - DEBUG, TRACE or ALL on the general IdP, OpenSAML or root loggers: `low`
  - a log retention (`idp.loghistory`) longer than the DFN example of 7 days: `info`
- New local check `LOCAL-ENC` for assertion encryption:
  - `idp.encryption.config` set to CBC: `medium`
  - `idp.encryption.config` not set: `low`
  - per-SP CBC exceptions in `relying-party.xml` or via a CBC `Algorithm` metadata filter, listing the SPs or tags: `info`
  - an `Algorithm` metadata filter placed before the `SignatureValidation` filter: `medium`
- Both checks are added to the local check list.

Not in this change: whether a `SignatureValidation` filter exists at all (CLAUDE.md local check 6). That comes as its own change.

## Capabilities

### New Capabilities
- `local-logging`: rules for IdP log levels and log retention.
- `local-encryption`: rules for the assertion encryption algorithm configuration.

### Modified Capabilities
None.

## Impact

- New code in `internal/checks/` and a few helpers in `internal/idp/` (logback variable resolution).
- Default IdP 5.3.0 installs will get `LOCAL-LOG-003` (info, 180 days retention). They get no other new finding, because the shipped `idp.properties` sets GCM and INFO levels.
- Still standard library only.
