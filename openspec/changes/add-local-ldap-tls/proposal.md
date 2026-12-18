# Proposal

## Why

The IdP sends the bind password of its service account and every user's login password to the LDAP/AD directory. Without TLS, or with TLS that does not validate the server certificate, these passwords can be read or intercepted on the network. DFN requires a validated connection: the IdM host name must be in the server certificate, and the root certificate of the PKI must be configured. This is local check 8 from CLAUDE.md.

## What Changes

- New local check `LOCAL-LDAP`. It reads the LDAP connection settings for authentication (`idp.authn.LDAP.*`) and attribute resolution (`idp.attribute.resolver.LDAP.*`, which default to the authentication values) and reports:
  - no TLS (`ldap://` URL with `useStartTLS = false`, or `sslConfig = disabled`): `high`, or `info` if the host is loopback
  - `sslConfig = jvmTrust` (trusts every CA in the Java `cacerts`): `medium`
  - `sslConfig = certificateTrust` without `trustCertificates`, or the file does not exist: `medium`
  - `disableHostnameVerification="true"` on a data connector in `conf/attribute-resolver*.xml`: `high`
- The check runs whenever an LDAP URL is configured, whether or not an LDAP login flow is active.
- The check is added to the local check list.

Out of scope: whether the trust anchor file is the correct root of the directory's PKI, and LDAP settings written directly into XML instead of properties (except `disableHostnameVerification`).

## Capabilities

### New Capabilities
- `local-ldap-tls`: rules for TLS and certificate validation of the IdP's LDAP/AD connections.

### Modified Capabilities
None.

## Impact

- New code in `internal/checks/`, reusing `idp.LoadProperties`, `idp.ResolvePath`, `expandProps` and `scanXML`.
- IdPs with the shipped `ldap.properties` pointing to localhost get at most an `info` finding.
- Still standard library only.
