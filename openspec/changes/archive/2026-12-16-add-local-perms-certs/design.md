# Design

## Context

The CLI frame from `add-cli-skeleton` exists (`internal/checks` with empty `Local` and `Remote` lists, `internal/finding`). Both new checks need the same input: the key and certificate paths of the IdP. Constraints: standard library only, Linux, FreeBSD and Windows. See proposal.md for motivation and specs/ for the rules.

## Goals / Non-Goals

**Goals:**
- Two checks, `LOCAL-PERM` and `LOCAL-CERT`, registered in `checks.Local`.
- Every rule in the specs has a stable rule ID and a unit test.

**Non-Goals:**
- Windows ACLs. On Windows only an `info` finding is produced, as decided with the user.
- Webserver/TLS certificates. Those belong to the remote TLS check.
- PKCS#12 and Java keystores (`idp-backchannel.p12`, `sealer.jks`). Only their permissions are checked, not their contents.
- Any change to `idp.properties` handling beyond what the two checks need.

## Decisions

### Shared IdP configuration reader
`internal/idp` loads `conf/idp.properties` and returns the resolved credential paths:
```go
type Credential struct{ Name, KeyPath, CertPath string } // Name: "signing", "encryption", "encryption.2"
func Credentials(idpHome string) ([]Credential, error)
```
Both checks call it. Alternative: each check parses on its own. That duplicates parsing and lets the two disagree about paths.

The properties parser handles `key=value` and `key: value` (with spaces around the separator, as the shipped file uses), `#` and `!` comments, and trailing-backslash line continuation.

Verified against the shipped IdP 5.3.0 defaults (`idp-conf-impl-5.3.0.jar`, `conf/idp.properties`):
- `idp.signing.key|cert = %{idp.home}/credentials/idp-signing.key|crt`
- `idp.encryption.key|cert = %{idp.home}/credentials/idp-encryption.key|crt`
- `idp.encryption.key.2|cert.2` commented out (example `idp-encryption-old.key|crt`)
- `idp.sealer.storeResource = %{idp.home}/credentials/sealer.jks`, `idp.sealer.versionResource = …/sealer.kver`
- `idp.searchForProperties = true`, `idp.additionalProperties = /credentials/secrets.properties`

The same values are the fallbacks when a property is unset. `encryption.2` is included only when set.

Load order: `conf/idp.properties` first. Then the comma-separated `idp.additionalProperties` (paths relative to the IdP home). Then, if `idp.searchForProperties` is true, all other `conf/**/*.properties` in lexical order. The first definition of a key wins, so `idp.properties` takes precedence. Shortcut: the Shibboleth docs do not document which directories `idp.searchForProperties` searches or how conflicting keys are resolved. `conf/**` with first-wins is an assumption. Upgrade when the IdP source or a real installation shows otherwise.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-PERM-001 | high | readable by others |
| LOCAL-PERM-002 | high | writable by group or others |
| LOCAL-PERM-003 | info | differs from DFN example `root:ssl-cert 0640` |
| LOCAL-PERM-004 | info | not tested on Windows |
| LOCAL-CERT-001 | high | configured file missing |
| LOCAL-CERT-002 | critical / high / medium | expired / < 30 days / < 90 days |
| LOCAL-CERT-003 | medium | validity period > 1170 days |
| LOCAL-CERT-004 | high | self-signed RSA < 3072 bit |
| LOCAL-CERT-005 | low | Let's Encrypt issuer |
| LOCAL-CERT-006 | medium | PEM format violation or DER |
| LOCAL-CERT-007 | medium | encrypted key without `privateKeyPassword` |
| LOCAL-CERT-008 | high | key does not match certificate |
| LOCAL-CERT-009 | info | BSI: RSA < 3072 (CA-issued) or ECDSA < 256 |
| LOCAL-CERT-010 | info | BSI: certificate signed with RSA PKCS#1 v1.5 |

`Check.ID` stays `LOCAL-PERM` / `LOCAL-CERT` (used in error messages). `Finding.CheckID` carries the rule ID, so the TSV can be filtered per rule. `reference` points to the DFN certificate pages, or to BSI TR-03116-4 for 009 and 010.

### Permissions: build tags
`perms_unix.go` (`//go:build !windows`) reads mode bits from `os.Stat` and the owner UID from `syscall.Stat_t`. `perms_windows.go` returns the single `info` finding. `os.Stat` follows symlinks, so a symlinked key is judged by its target. Alternative: one file with `runtime.GOOS` checks. That does not compile, because `syscall.Stat_t` does not exist on Windows.

### Certificates: parsing
- `encoding/pem` and `crypto/x509` only.
- PEM rules are checked on the raw bytes before decoding: first line, trailing whitespace including `\r`. DER is detected by "no PEM block and first byte `0x30`".
- Keys: PKCS#8, PKCS#1 and SEC1 EC. Encrypted means PEM type `ENCRYPTED PRIVATE KEY` or a `Proc-Type` header containing `ENCRYPTED`. Encrypted keys are never decrypted, so the key/cert match is skipped for them.
- Match test: `cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.Public())`.
- "Self-signed" means `bytes.Equal(cert.RawIssuer, cert.RawSubject)`. Shortcut: a certificate from a local CA counts as CA-issued, so RSA < 3072 there yields only `info`, although DFN treats local CAs like self-signed. Upgrade if local CAs turn out to be common.
- PKCS#1 v1.5 means `SignatureAlgorithm` in `{SHA256WithRSA, SHA384WithRSA, SHA512WithRSA, SHA1WithRSA, MD5WithRSA}`.
- Let's Encrypt means `"Let's Encrypt"` in `cert.Issuer.Organization`.

### credentials.xml lookup
Scan `conf/credentials.xml` with `encoding/xml` tokens. For each element, collect the key reference from the `privateKeyResource` or `privateKey` attribute (any namespace prefix; the shipped file uses `p:privateKeyResource="%{idp.signing.key}"`) or from a `<property name="privateKeyResource|privateKey" value="…">` child, and the same for `privateKeyPassword`. A key counts as having a password when an element references it (by `%{idp.signing.key}`-style placeholder or by its resolved path) and has a non-empty `privateKeyPassword`. The permission check reuses "contains `privateKeyPassword`" to decide whether `credentials.xml` is a secret.

### Deduplication
Paths are cleaned (`filepath.Clean`) and processed once per check. When signing and encryption use the same file, each rule fires once, with the target naming the file and the purposes that use it.

### Time
`var now = time.Now` in the certificate check, overridden in tests. Expiry thresholds are compared with `notAfter.Sub(now())`.

### Test fixtures
Keys and certificates are generated in the tests with `crypto/rand`, `crypto/x509` and `crypto/ecdsa`/`rsa`, written into `t.TempDir()`. No key material is committed: secret scanners would flag it, and fixed dates would expire. RSA-3072 generation is slow, so one key per size is generated once per test binary (`sync.Once`), and ECDSA is used where the key type does not matter.

## Risks / Trade-offs

- [Property search scope is assumed] → If an installation sets credential paths in a file outside `conf/**` or `idp.additionalProperties`, the check falls back to the defaults and may report "missing" (LOCAL-CERT-001). The finding text names the property, so users can see why.
- [Every default install gets LOCAL-PERM-003] → The IdP 5.3.0 installer sets key files to mode `600` by default (`idp.conf.credentials.filemode`), not the DFN example `0640`. That is safe, so the finding stays `info`.
- [Owner and permission tests cannot create root-owned files as a normal user] → Only the non-root branch of LOCAL-PERM-003 is unit-tested. The root branch is a single comparison.
- [Running as non-root fails with exit code 2 on unreadable keys] → Intended, so an unreadable key never counts as passed. The error text says to run as root or as the IdP user.
- [Local-CA certificates are treated as CA-issued] → Documented shortcut, see Decisions.
