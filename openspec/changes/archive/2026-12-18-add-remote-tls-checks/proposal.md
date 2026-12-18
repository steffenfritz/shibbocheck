# Proposal

## Why

The TLS setup of the IdP (or of the web server in front of it) protects every login and every SAML message. DFN sets rules only for the certificate chain; BSI TR-03116-4 ch. 2 gives the protocol and cipher suite baseline that CLAUDE.md adopts. Today an invalid server certificate also aborts the whole remote run with exit code 2 instead of being reported. This is the second of three remote changes (remote item 3 in CLAUDE.md).

## What Changes

- New remote check `REMOTE-TLS`, run before the HTTP checks, using about nine TLS handshakes (no HTTP requests) at the same rate limit:
  - server certificate expired, untrusted or wrong host name: `high`; expires in less than 30 days: `medium`
  - incomplete chain (missing intermediate): `high`; extra certificates beyond leaf and intermediates (e.g. the root): `low`
  - TLS 1.0 or 1.1 accepted: `high`; TLS 1.3 not offered: `info`
  - TLS 1.2 without `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` or the ECDSA variant: `low`
  - static RSA key exchange or CBC suites accepted: `info` (BSI hardening)
  - RC4 accepted: `high`; 3DES accepted: `medium`
  - one `info` finding listing what Go's `crypto/tls` cannot test: SSLv3, DHE suites, individual TLS 1.3 suites, CCM and CBC-SHA384 suites
- If REMOTE-TLS reported the server certificate as invalid, the HTTP and metadata checks continue without certificate validation (read-only GETs, no credentials), instead of failing the run.

Out of scope: OCSP/CRL revocation checks, certificate transparency, key exchange groups and signature algorithms offered in the handshake, the backchannel port 8443.

## Capabilities

### New Capabilities
- `remote-tls`: rules for the IdP's TLS certificate chain, protocol versions and cipher suites.

### Modified Capabilities
- `remote-requests`: TLS handshakes count against the rate limit; certificate validation is skipped for the HTTP and metadata checks once REMOTE-TLS has reported the certificate.

## Impact

- New `internal/checks/remotetls.go`; `remote.go` gains the shared handshake helper, a test-replaceable root pool and the "certificate already reported" switch.
- `checks.Remote` becomes `RemoteTLS, RemoteHTTP, RemoteMetadata`; a run takes about 15 seconds.
- Tests use `httptest` servers with specific TLS configurations; no tests against real IdPs.
