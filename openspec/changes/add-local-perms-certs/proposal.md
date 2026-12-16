# Proposal

## Why

The local mode runs no checks yet. The two most common DFN-AAI failure points are SAML certificates (an expired certificate gets the IdP removed from the federation automatically) and private keys or secrets readable by other users on the host. These are the first real checks, implementing local checks 1 and 2 from CLAUDE.md.

## What Changes

- New local check for file permissions on the SAML private keys, the `credentials/` directory and its files, and `conf/credentials.xml`. Unix permission bits only. On Windows the check reports "not tested".
- New local check for the SAML signing and encryption certificates and keys configured in `conf/idp.properties`. It covers expiry, validity period, key length, PEM format rules, passphrase-protected keys without a configured password, key/certificate mismatch, Let's Encrypt issuers, and BSI hardening hints.
- The IdP's key and certificate paths are read from `conf/idp.properties`, falling back to the Shibboleth defaults under `credentials/`.
- Both checks are added to the local check list, so `shibbocheck local` produces real findings for the first time.

## Capabilities

### New Capabilities
- `local-permissions`: rules for file and directory permissions of IdP secrets on the local host.
- `local-certificates`: rules for the IdP's SAML signing and encryption certificates and private keys.

### Modified Capabilities
None. `cli` and `findings-report` are used unchanged.

## Impact

- New code under `internal/checks/` (or sub-packages), plus test fixtures generated at test time.
- `shibbocheck local` now returns exit code 1 or 2 on real IdPs where it used to return 0.
- Reading private keys needs root or the IdP user. Otherwise the certificate check fails with exit code 2 and a hint.
- Still standard library only.
