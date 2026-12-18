# Design

## Context

See proposal.md for motivation and specs/local-ldap-tls for the rules. Sources:

- Shibboleth IdP5 LDAPAuthnConfiguration (https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199505688): `idp.authn.LDAP.useStartTLS` default `true`; `idp.authn.LDAP.sslConfig` default `certificateTrust`, values `jvmTrust`, `certificateTrust`, `keyStoreTrust` and `disabled` ("Does not allow SSL or startTLS connections"); `trustCertificates` and `trustStore` have no default. `jvmTrust` "is bad practice" and is already removed on the attribute resolution side.
- Shibboleth IdP5 LDAPConnector (https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199503855): `idp.attribute.resolver.LDAP.*` "take their defaults from the values of the similarly-named authentication properties". `disableHostnameVerification` is an XML attribute of the connector, default `false`.
- DFN de:shibidp:config-idm (https://doku.tid.dfn.de/de:shibidp:config-idm): example uses `ldaps://…:636`, `useStartTLS = false`, `sslConfig = certificateTrust`, `trustCertificates` pointing to the PKI root. Rules: "Der Hostname des IdM muss im Zertifikat enthalten sein" and "Der Pfad zum Root-Zertifikat der verwendeten PKI muss angegeben werden."

`idp.LoadProperties` already merges the auto-located `conf/*.properties`, including `conf/ldap.properties`.

## Goals / Non-Goals

**Goals:**
- Flag LDAP connections that send passwords without TLS or without real certificate validation.

**Non-Goals:**
- Deciding whether LDAP is actually used by an active login flow (decided: always check, loopback is `info`).
- Validating the trust anchor's content or matching it against the directory server.
- LDAP settings set directly as XML attributes on the connector (other than `disableHostnameVerification`), and `<TrustCertificates>` child elements.
- `trustStore` contents with `keyStoreTrust`.

## Decisions

### Effective settings
A small struct `ldapConn{name, url, startTLS, sslConfig, trust string}` built per prefix. For the resolver, each key falls back to the authn key. Values pass through `expandProps` so the shipped `%{idp.authn.LDAP.ldapURL}` references resolve. Booleans are parsed case-insensitively; anything other than `false` counts as the default `true`, as Spring would fail on garbage anyway.

If the resolver struct equals the authn struct, only the authn connection is checked. The target is `conf/ldap.properties (authentication)` or `(attribute resolution)`.

### TLS detection
The URL may hold several space-separated URLs (ldaptive allows it). Plain means: any URL with scheme `ldap` (case-insensitive) and `startTLS == false`, or `sslConfig == disabled`. Loopback means every host is `localhost` or `netip` loopback; then severity `info`.

### Trust anchors
Only checked when TLS is in use (no LOCAL-LDAP-001). `jvmTrust` → 002. `certificateTrust` (or unset) → resolve `trust` with `idp.ResolvePath`; empty or `os.Stat` not-exist → 003. An unresolvable placeholder is reported in 003's detail as "cannot resolve", not as a tool error.

### Host name verification
`scanXML` over `filepath.Glob(conf/attribute-resolver*.xml)`. Any start element with attribute `disableHostnameVerification` equal to `true` (trimmed, case-insensitive) gives 004 with the element's `id`.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-LDAP-001 | high (info on loopback) | LDAP connection without TLS |
| LOCAL-LDAP-002 | medium | `sslConfig = jvmTrust` |
| LOCAL-LDAP-003 | medium | `certificateTrust` without existing `trustCertificates` |
| LOCAL-LDAP-004 | high | `disableHostnameVerification="true"` |

Reference for all: the DFN config-idm page; 002 additionally names the Shibboleth LDAPAuthnConfiguration page in the detail.

## Risks / Trade-offs

- [IdPs that do not use LDAP but keep a non-loopback `ldapURL` get findings] → Accepted by decision; the finding says to remove the unused settings.
- [Connectors configured fully in XML are not evaluated] → Shortcut documented in code; upgrade if users report it.
- [Only `attribute-resolver*.xml` in `conf/` is scanned, not other files listed in `idp.service.attribute.resolver.resources`] → Shortcut; covers the default layout.
