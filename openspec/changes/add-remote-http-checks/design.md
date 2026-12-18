# Design

## Context

See proposal.md and the three specs. Facts verified 2026-12-18:

- IdP 5.3.0 distribution (`webapp/WEB-INF/jsp/status.jsp`): the status page is plain text with `### Identity Provider Information` and `idp_version: <version>`; `bin/status.sh` uses the path `/status` under the IdP context, i.e. `/idp/status`. DFN tests it with `curl https://idp…/idp/status`.
- Shibboleth IdP5 docs: `metrics` serves JSON at `/idp/profile/admin/metrics`; `reload-service` and `reload-metadata` reload on a plain GET; `mdquery` can force entities into cache; no HTTP status code for access denial is documented (the IdP shows its error view). Session cookie default `__Host-shib_idp_session`; container cookie `JSESSIONID`; `idp.cookie.secure` defaults to `false`; SAML needs `SameSite=None`.
- DFN (de:shibidp:install, prepare-http): status must be open to the institution's network and the DFN monitoring networks; Apache with AJP in front of Tomcat; HSTS only in the Windows example.

## Goals / Non-Goals

**Goals:**
- Report what anyone on the network can learn or exploit over HTTP, with few, harmless requests.

**Non-Goals:**
- TLS analysis (change B), ECP login (change C), `--fetch-data` in remote mode.
- Context paths other than `/idp`.
- Detecting whether the checking host is inside the institution or DFN monitoring network.

## Decisions

### Request layer (`remote.go`)
`remoteGet(base *url.URL, path string) (*remoteResp, error)` with `remoteResp{path string; status int; header http.Header; body []byte}`. Package variables `remoteClient` (an `http.Client` with 15 s timeout, `CheckRedirect` returning `http.ErrUseLastResponse`) and `remoteDelay` (1 s; tests set 0), plus a mutex-guarded `lastRequest` time so the spacing holds across both checks. Base is `scheme://host[:port]` of `--url`. Body read through `io.LimitReader(1 MiB)`. Errors are wrapped with the full URL.

### REMOTE-HTTP (`remotehttp.go`)
Fetch the five paths, then run the rules over the slice of responses:
- 001: status `200` and body contains either marker; the version is taken from the `idp_version:` line.
- 002: status `200` and `json.Unmarshal` into `map[string]any` succeeds.
- 003: collect `Server` values with a digit, `X-Powered-By` values, and regex matches `Apache Tomcat/[0-9][\w.]*` and `Jetty:// ?[0-9][\w.]*` in bodies; one finding if non-empty, sorted and de-duplicated.
- 004: regex `(?m)\bat (?:java|javax|jakarta|org|net|com)\.[\w$.]+\(` or `java\.lang\.\w*Exception`; one finding per path.
- 005: any response with `Strict-Transport-Security` whose `max-age` parses to > 0 → no finding.
- 006–009: parse `Set-Cookie` with `http.ParseSetCookie`; session cookie if the name, with `__Host-`/`__Secure-` stripped, equals `JSESSIONID` or contains `shib_idp_session`. `SameSite` missing means `SameSite == 0` (`http.SameSiteDefaultMode` counts as missing). Cookie values are never put into findings.
- 010: first `Server` header matching `(?i)apache|nginx|microsoft-iis|litespeed|caddy` (but not `Apache-Coyote`, which is Tomcat itself), or any `Via`.

Targets are the full URL of the path; 003, 005, 008–010 use the base URL.

### REMOTE-MD (`remotemd.go`)
`encoding/xml` decode of the root element; require local name `EntityDescriptor`. Token scan (as `scanXML` does, but on bytes): inside `KeyDescriptor`, remember `use` (empty = both), collect `X509Certificate` text, base64-decode (whitespace removed), `x509.ParseCertificate`, de-duplicate by DER and merge uses. Endpoint check: any element with a `Location`/`ResponseLocation` attribute starting `http://` (case-insensitive).

### Reusing certificate rules
A wrapper `remoteCertRules(cert, target)` calls `certRules` and relabels the findings (`Mode` = `remote`, `LOCAL-` → `REMOTE-`). The certificate rules stay in one place and local callers are unchanged.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| REMOTE-HTTP-001 | medium | `/idp/status` reachable |
| REMOTE-HTTP-002 | medium | metrics reachable |
| REMOTE-HTTP-003 | low | version banner |
| REMOTE-HTTP-004 | medium | stack trace |
| REMOTE-HTTP-005 | low | no HSTS |
| REMOTE-HTTP-006 | medium | session cookie without `Secure` |
| REMOTE-HTTP-007 | low | session cookie without `HttpOnly` |
| REMOTE-HTTP-008 | info | session cookie without `SameSite` |
| REMOTE-HTTP-009 | info | no session cookie seen |
| REMOTE-HTTP-010 | info | front-end web server |
| REMOTE-MD-001 | info | metadata not served |
| REMOTE-MD-002 | medium | `http://` endpoint |
| REMOTE-CERT-* | as local | metadata certificate rules |

References: DFN install page for 001; Shibboleth AdministrativeConfiguration for 002; Shibboleth SecurityConfiguration/SessionConfiguration for 006–008; the other rules reference the DFN prepare-http page.

## Risks / Trade-offs

- [The metrics JSON layout is not documented] → 002 only requires a JSON object with `200`; an error page is HTML, so false positives are unlikely.
- [The checking host may legitimately be allowed] → 001/002 say so in the detail; severity stays `medium` by decision.
- [A self-signed or otherwise invalid server certificate makes the whole remote run fail with exit 2] → Accepted until change B reports TLS problems as findings; the error message names the TLS failure.
- [Error pages differ between Jetty, Tomcat and proxies] → Banner and stack-trace regexes are conservative; misses are possible, false positives unlikely.
- [Six requests at one per second take about six seconds] → Intended (low request rate).
