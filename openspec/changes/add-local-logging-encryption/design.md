# Design

## Context

`internal/idp` already loads IdP properties (`LoadProperties`) and `internal/checks` holds `LOCAL-PERM` and `LOCAL-CERT`. See proposal.md for motivation and specs/ for the rules.

Verified against the shipped IdP 5.3.0 configuration (`idp-conf-impl-5.3.0.jar`):
- `conf/logback.xml` loads only `<variable file="${idp.home}/conf/idp.properties"/>`, not the other property files. It then defines `<variable name="idp.loglevel.messages" value="${idp.loglevel.messages:-INFO}"/>` and the same pattern for `encryption`, `idp`, `opensaml` and others. The root level is `${idp.loglevel.root:-INFO}`, and `idp.loghistory` defaults to `${idp.loghistory:-180}`.
- The loggers are `PROTOCOL_MESSAGE`, `org.opensaml.saml.saml2.encryption.Encrypter|Decrypter`, `net.shibboleth.idp` and `org.opensaml.saml`.
- `conf/idp.properties` sets `idp.encryption.config = shibboleth.EncryptionConfiguration.GCM` and no `idp.loglevel.*`.
- The shipped `relying-party.xml` contains no CBC references. The DFN override patterns come from https://doku.tid.dfn.de/de:shibidp:config-encryption.

## Goals / Non-Goals

**Goals:**
- Resolve log levels exactly like logback for the shipped file structure, including levels hard-coded by admins.

**Non-Goals:**
- Full logback semantics: `<include>`, `<if>`, scan or JNDI, system properties, `springProperty`.
- Logger name hierarchy. Only the named loggers and root are evaluated, not a parent logger like `org.opensaml` on DEBUG.
- Metadata signature presence (local check 6), Shibboleth-Audit or F-TICKS configuration.

## Decisions

### Logback resolution in `internal/idp`
```go
func LogLevels(idpHome string) (levels map[string]string, vars map[string]string, err error)
```
- Scan `conf/logback.xml` with `encoding/xml` tokens in document order.
- `<variable file="...">`: substitute, then load that file with `ParseProperties` into `vars`. A missing file is ignored, as logback does.
- `<variable name value>`: `vars[name] = subst(value)`.
- `<logger name level>`: `levels[name] = upper(subst(level))`. `<root level>`: `levels[""]`.
- `subst` handles `${name}` and `${name:-default}` with nested braces by counting depth. An unresolved `${name}` without a default stays as is, so it never matches DEBUG.
- `idp.home` is pre-seeded in `vars` with the IdP home.

Alternative: reuse `LoadProperties`. Rejected, because logback loads only `idp.properties`, while the IdP itself loads more. Using the IdP rules would report levels logback never sees.

A logger missing from the map inherits `levels[""]` (root). Shortcut: no logger-hierarchy walk. Upgrade if admins set DEBUG on parent loggers like `org.opensaml`.

### Encryption config
`idp.encryption.config` comes from `idp.LoadProperties`, because the IdP, not logback, reads it.

### relying-party.xml scan
Token scan with a stack of open elements. Each element records:
- `relyingPartyIds` (attribute, any prefix),
- `parent` (attribute),
- whether it or a descendant has an attribute value exactly `shibboleth.SecurityConfiguration.CBC`,
- `p:values`/`values` of descendant elements whose `parent` or class contains `TagCandidate`.

On `EndElement` of a bean whose `parent` is `RelyingPartyByName` or `RelyingPartyByTag` and that saw a CBC reference: emit `LOCAL-ENC-003` (`info`) with IDs or tag values, and mark the reference as handled. CBC references not handled by such a bean emit `LOCAL-ENC-001` (`medium`) once.

Shortcut: `relyingPartyIds` given as a `<constructor-arg>` or list child is reported as "(IDs not parsed)". Upgrade if seen in practice.

### metadata-providers.xml CBC exceptions
DFN also uses the `Algorithm` metadata filter to give listed SPs AES-CBC (`<md:EncryptionMethod Algorithm="…#aes128-cbc"/>` plus `<Entity>` children). While inside an `Algorithm` filter at any depth, the scan notes whether an `EncryptionMethod` algorithm ends in `-cbc` and collects trimmed `Entity` text. On the filter's end it emits `LOCAL-ENC-003` (`info`) with the entity IDs. This reuses the rule ID of the `relying-party.xml` exceptions, because the meaning is the same: a per-SP CBC exception. `scanXML` gets an optional character-data callback for this.

### metadata-providers.xml order
Token scan. For each `MetadataProvider` element, record the `xsi:type` local part (text after `:`) of its direct `MetadataFilter` children in order. If `Algorithm` appears before `SignatureValidation`, emit `LOCAL-ENC-004`. Filters nested inside a `Chaining` filter are not considered (shortcut). A missing file yields no finding.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-LOG-001 | high | message/encryption logger at DEBUG, TRACE or ALL |
| LOCAL-LOG-002 | low | `net.shibboleth.idp`, `org.opensaml.saml` or root at DEBUG, TRACE or ALL |
| LOCAL-LOG-003 | info | `idp.loghistory` > 7 days |
| LOCAL-ENC-001 | medium | CBC globally (property or default relying party) |
| LOCAL-ENC-002 | low | `idp.encryption.config` not set |
| LOCAL-ENC-003 | info | per-SP CBC exception (one per override bean or CBC `Algorithm` filter) |
| LOCAL-ENC-004 | medium | `Algorithm` filter before `SignatureValidation` |
| LOCAL-ENC-005 | info | custom `idp.encryption.config` not evaluated |

References: `de:shibidp:config-log` for 003, `de:shibidp:config-encryption` for the ENC rules. LOG-001 and LOG-002 have no DFN statement, so they reference the comment in the shipped `logback.xml` ("Logs unencrypted SAML at DEBUG level") and link the DFN logging page.

### Tests
Test inputs are trimmed excerpts of the shipped 5.3.0 `logback.xml` and `relying-party.xml` structure plus the DFN override snippets, written as Go string constants like the existing `credentials.xml` test. The upstream files are not vendored.

## Risks / Trade-offs

- [Logback features outside the subset (includes, conditionals) can hide a DEBUG level] → The check then reports nothing for that logger. Documented as a non-goal. The shipped and DFN configurations do not use them.
- [`idp.loghistory` > 7 fires on almost every install] → `info` only, as decided with the user. It does not change the exit code.
- [Unparsed relying party ID forms] → Still reported, with "(IDs not parsed)", so a CBC override is never silent.
