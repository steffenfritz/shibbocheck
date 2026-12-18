# Proposal

## Why

The shipped IdP 5.3.0 `conf/ldap.properties` gives two false `medium` findings (exit code 1) on every IdP that does not use LDAP. It points to `ldap://localhost:10389` with StartTLS on, and `trustCertificates` names `credentials/ldap-server.crt`, which Shibboleth does not ship. The resolver keys use Spring's default syntax (`%{idp.authn.LDAP.trustCertificates:undefined}`), which `expandProps` leaves unexpanded, so the resolver connection looks different and is reported again as "cannot resolve placeholder".

## What Changes

- `expandProps` understands `%{name:default}`: the property value if set, else the default. Substituted values are expanded again (bounded), so `%{idp.home}` inside a referenced property resolves. This applies to all checks using `expandProps` (LDAP, metadata, access control).
- In the LDAP check, the value `undefined` for `trustCertificates` counts as unset (Shibboleth's sentinel in the shipped file).
- Trust anchor findings (LOCAL-LDAP-002, -003) are not produced for a connection whose hosts are all loopback: the traffic does not leave the machine, and it is the shipped default.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `local-ldap-tls`: placeholder defaults are expanded; trust anchor rules skip loopback connections; `undefined` counts as unset.

## Impact

- `internal/checks/metadata.go` (`expandProps`), `internal/checks/ldap.go`, tests.
- IdPs with the shipped `ldap.properties` get no LDAP finding (StartTLS is on, so LOCAL-LDAP-001 does not apply).
