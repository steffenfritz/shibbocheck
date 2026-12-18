# Proposal

## Why

A first run against a real IdP reported `REMOTE-CERT-002` (`critical`, expired) for the certificate in `/idp/shibboleth`. The user first took it for the web server certificate, which is valid. In fact `/idp/shibboleth` serves the local file `metadata/idp-metadata.xml`. Its certificate need not be the one the IdP signs with (`idp.signing.cert`) or the one registered in the DFN-AAI metadata: the file is often left stale after a key change. The finding therefore claims more than a remote check can know, and gives no handle for comparing.

## What Changes

- Every `REMOTE-CERT-*` finding keeps its severity. Its detail gains:
  - the certificate's SHA-256 fingerprint
  - a note that this is the certificate in `metadata/idp-metadata.xml` served at `/idp/shibboleth`
  - how to compare: `idp.signing.cert`/`idp.encryption.cert` (`shibbocheck local`) and the DFN metadata administration
  - that the file must be updated in any case
- README: one sentence on what REMOTE-CERT checks.

Out of scope: fetching DFN metadata or an MDQ service to compare automatically; changing severities.

## Capabilities

### Modified Capabilities
- `remote-metadata`: the REMOTE-CERT detail names the source and the fingerprint.

## Impact

- `internal/checks/remotemd.go` (`remoteCertRules`), its test, README.
