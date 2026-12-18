# Design

## Context

See proposal.md and the specs. Verified 2026-12-18 with Go 1.27.5 against local `httptest` servers: a `crypto/tls` client with explicit `MinVersion`/`MaxVersion` and `CipherSuites` negotiates TLS 1.0, TLS 1.1, static RSA (`TLS_RSA_WITH_AES_128_GCM_SHA256`), ECDHE AES-CBC, 3DES and (per `tls.InsecureCipherSuites`) RC4. Go has no SSLv3, no DHE suites, no CCM, no `*_CBC_SHA384` suites, and ignores `CipherSuites` for TLS 1.3. CLAUDE.md fixes the severities for TLS < 1.2, missing TLS 1.3, the required TLS 1.2 suite, static RSA and CBC; the user decided RC4 `high`, 3DES `medium` and the certificate severities.

## Goals / Non-Goals

**Goals:**
- Classify the TLS setup with few handshakes and report untestable features honestly.

**Non-Goals:**
- Revocation (OCSP/CRL), CT, supported groups, signature algorithms, port 8443, full cipher enumeration.

## Decisions

### Handshake helper (`remote.go`)
`remoteHandshake(u *url.URL, cfg *tls.Config) (tls.ConnectionState, error)` dials `host:port` (port 443 if none) with a 15 s `net.Dialer` timeout, uses `tls.Client` with `ServerName` = host and `InsecureSkipVerify: true` (validation is done by the caller on `PeerCertificates`), and takes the same mutex/spacing as `remoteGet`. A test-replaceable `remoteRoots *x509.CertPool` (nil = system pool) is used for validation.

### Certificate probe
Default config (TLS 1.2–1.3). Validate `PeerCertificates[0]` with `x509.VerifyOptions{DNSName: host, Intermediates: rest, Roots: remoteRoots}`:
- `x509.CertificateInvalidError` with `Expired` → 001 "expired on …"
- `x509.HostnameError` → 001 "host name mismatch"
- `x509.UnknownAuthorityError`: if the last sent certificate is not self-signed (issuer ≠ subject) → 003 "intermediate probably missing", else → 001 "untrusted (self-signed or unknown CA)"
- other errors → 001 with the error text
- valid and `NotAfter` < now + 30 days → 002
- valid: every sent certificate whose raw bytes are not in the verified chain, or that is self-signed, → one 004 listing their subjects

When 001 or 003 is produced, a package variable `remoteSkipVerify` is set; `RemoteTLS` resets it to false at the start of each run. `remoteGet` uses a client clone with `InsecureSkipVerify` while it is set. Shortcut: package-level state, fine for one run per process; upgrade if checks ever run concurrently.

### Protocol and suite probes
Nine handshakes in total: certificate probe; TLS 1.0, 1.1, 1.3 (`Min = Max`, all suites incl. insecure for 1.0/1.1); TLS 1.2 with each suite group. Groups are built from `tls.CipherSuites()` and `tls.InsecureCipherSuites()` by name: `TLS_RSA_*` without RC4/3DES (static RSA), names with `_CBC_` but not `3DES` (AES-CBC), names with `RC4`, names with `3DES`. A handshake error means "not accepted"; the finding names `tls.CipherSuiteName` of the negotiated suite.

If the certificate probe fails at the connection level (dial or handshake error), the check returns an error naming `host:port`.

### Order
`checks.Remote = []Check{RemoteTLS, RemoteHTTP, RemoteMetadata}`, so the skip switch is set before the HTTP layer runs.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| REMOTE-TLS-001 | high | certificate expired, untrusted or wrong host name |
| REMOTE-TLS-002 | medium | certificate expires in < 30 days |
| REMOTE-TLS-003 | high | intermediate certificate missing |
| REMOTE-TLS-004 | low | extra certificates in the chain |
| REMOTE-TLS-005 | high | TLS 1.0 or 1.1 accepted |
| REMOTE-TLS-006 | info | TLS 1.3 not offered |
| REMOTE-TLS-007 | low | required TLS 1.2 ECDHE AES-128-GCM suite missing |
| REMOTE-TLS-008 | info | static RSA key exchange accepted |
| REMOTE-TLS-009 | info | AES-CBC accepted |
| REMOTE-TLS-010 | high | RC4 accepted |
| REMOTE-TLS-011 | medium | 3DES accepted |
| REMOTE-TLS-012 | info | features not testable with Go |

References: BSI TR-03116-4 for 005–009 and 012; DFN de:certificates for 001–004; RFC 7465 for 010; https://sweet32.info for 011.

## Risks / Trade-offs

- [Go might drop TLS 1.0/1.1 or RC4 client support in a future release] → The probes would then fail as "not accepted" and wrongly pass. Mitigation: a unit test against a local server that accepts TLS 1.0 and RC4 fails the build if Go stops offering them.
- [Skipping verification for the HTTP layer] → Only after the invalid certificate is reported, only for GETs without credentials; ECP (change C) must validate.
- [Nine handshakes at one per second] → About nine seconds per run; intended.
