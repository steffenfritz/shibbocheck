# shibbocheck

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/steffenfritz/shibbocheck/badge)](https://scorecard.dev/viewer/?uri=github.com/steffenfritz/shibbocheck)
[![CodeQL](https://github.com/steffenfritz/shibbocheck/actions/workflows/codeql.yml/badge.svg)](https://github.com/steffenfritz/shibbocheck/actions/workflows/codeql.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

shibbocheck tests your Shibboleth IdP for configuration errors and vulnerabilities, measured against the DFN-AAI setup.

> Status: early development. All planned local checks (versions, plugins, permissions, certificates, logging, assertion encryption, metadata, access control, LDAP TLS, Java and servlet container) and remote checks (TLS, HTTP exposure, IdP metadata) are implemented, but not yet tried against a production IdP.

## Download and verify

Each [release](https://github.com/steffenfritz/shibbocheck/releases) has archives for Linux (x86_64), FreeBSD (x86_64), Windows (x86_64) and macOS (Apple silicon), plus `SHA256SUMS` and its signature `SHA256SUMS.asc`. The signature is made with the maintainer's key, which never leaves the maintainer's machine:

```
Steffen Fritz <steffen@fritz.wtf>
5804 8EE6 616E AA78 DC32  0A69 68C3 B202 1E2E 1396
```

```
curl -sL https://raw.githubusercontent.com/steffenfritz/shibbocheck/main/release-key.asc | gpg --import
gpg --fingerprint 58048EE6616EAA78DC320A6968C3B2021E2E1396   # compare with the fingerprint above
gpg --verify SHA256SUMS.asc SHA256SUMS                         # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS                       # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
```

The macOS binary is not notarized by Apple. If you downloaded it with a browser, remove the quarantine flag: `xattr -d com.apple.quarantine shibbocheck`.

The builds are reproducible: `go run ./tools/release <tag> <outdir>` in a clean checkout of the tag, with the Go version from `go.mod`, gives the same `SHA256SUMS`.

## Build

```
go build ./cmd/shibbocheck
```

Standard library only. Builds for Linux, FreeBSD, macOS and Windows.

## Usage

```
shibbocheck local  --idp-home /opt/shibboleth-idp [--tsv out.tsv] [--fetch-data]
                   [--java-home /usr/lib/jvm/java-17-openjdk-amd64] [--container-home /usr/share/tomcat10]
shibbocheck remote --url https://idp.example.org  [--tsv out.tsv]
shibbocheck version
```

- `local` checks the IdP installation on this machine.
- `remote` checks the IdP over the network. Only `https` URLs are accepted.
- `--tsv <file>` also writes all findings to a TSV file. An existing file is overwritten.
- `--fetch-data` (local) downloads current Shibboleth version data and endoflife.date container data for this run; nothing is stored. Without it, the data embedded in the binary is used and no network access happens.
- `version` (or `--version`) prints the version the binary was built from, `(devel)` for a plain `go build`.
- `--java-home` and `--container-home` (local) name the Java runtime and the Tomcat or Jetty home. Without them, shibbocheck looks in `JAVA_HOME`, `/etc/alternatives/java`, `/usr/lib/jvm/default-java`, `CATALINA_HOME`, `JETTY_HOME`, `/usr/share/tomcat11`, `/usr/share/tomcat10`, `/usr/share/jetty12`, `/opt/tomcat*` and `/opt/jetty*` (not on Windows) and uses the first match.

Run `local` as root or as the user the IdP runs as. Otherwise the private keys cannot be read, and the run ends with exit code 2 instead of silently skipping them.

## Local checks

Key and certificate paths are read from `conf/idp.properties`, the files in `idp.additionalProperties` and, if `idp.searchForProperties` is true, `conf/**/*.properties`. Unset paths fall back to the IdP 5 defaults (`credentials/idp-signing.key|crt`, `credentials/idp-encryption.key|crt`).

| Rule | Severity | Finding |
|------|----------|---------|
| LOCAL-VER-001 | critical | IdP major version below 5 (end of life) |
| LOCAL-VER-002 | high | IdP v5 older than the current release |
| LOCAL-VER-003 | info | IdP version not in the release data |
| LOCAL-VER-004 | info | Embedded release data older than 30 days |
| LOCAL-PLUG-001 | high | Plugin version marked `Secadv` or `Withdrawn` by Shibboleth |
| LOCAL-PLUG-002 | low | Plugin out of date |
| LOCAL-PLUG-003 | medium | Plugin does not support the installed IdP version |
| LOCAL-PLUG-004 | info | Plugin not in Shibboleth's plugin index (e.g. third party) |
| LOCAL-PERM-001 | high | Private key, `credentials/` file or `credentials.xml` with a key password is readable by others |
| LOCAL-PERM-002 | high | Such a file or `credentials/` is writable by group or others |
| LOCAL-PERM-003 | info | Private key differs from the DFN example `root:ssl-cert 0640` |
| LOCAL-PERM-004 | info | File permissions not tested (Windows) |
| LOCAL-CERT-001 | high | Configured certificate or key file is missing |
| LOCAL-CERT-002 | critical / high / medium | Certificate expired / expires in < 30 days / < 90 days |
| LOCAL-CERT-003 | medium | Validity period over 1170 days (DFN maximum) |
| LOCAL-CERT-004 | high | Self-signed certificate with RSA key below 3072 bits |
| LOCAL-CERT-005 | low | Let's Encrypt certificate (discouraged by DFN) |
| LOCAL-CERT-006 | medium | Not PEM, DER, text before `-----BEGIN`, or trailing whitespace |
| LOCAL-CERT-007 | medium | Encrypted private key without `privateKeyPassword` in `credentials.xml` |
| LOCAL-CERT-008 | high | Private key does not match its certificate |
| LOCAL-CERT-009 | info | BSI hardening: RSA below 3072 (CA-issued) or ECDSA below 256 bits |
| LOCAL-CERT-010 | info | BSI hardening: certificate signed with RSA PKCS#1 v1.5 |
| LOCAL-LOG-001 | high | `PROTOCOL_MESSAGE` or the encrypter/decrypter logger at DEBUG, TRACE or ALL (clear-text assertions in the log) |
| LOCAL-LOG-002 | low | `net.shibboleth.idp`, `org.opensaml.saml` or root logger at DEBUG, TRACE or ALL |
| LOCAL-LOG-003 | info | `idp.loghistory` longer than the DFN example of 7 days |
| LOCAL-ENC-001 | medium | Assertions encrypted with AES-CBC for all SPs |
| LOCAL-ENC-002 | low | `idp.encryption.config` not set explicitly |
| LOCAL-ENC-003 | info | Per-SP AES-CBC exception in `relying-party.xml` or via an `Algorithm` metadata filter (lists the SPs or tags) |
| LOCAL-ENC-004 | medium | `Algorithm` metadata filter before the `SignatureValidation` filter |
| LOCAL-ENC-005 | info | Custom `idp.encryption.config` not evaluated |
| LOCAL-META-001 | high | Remote (HTTP) metadata loaded without `SignatureValidation` filter |
| LOCAL-META-002 | info | Local metadata file without `SignatureValidation` filter |
| LOCAL-META-003 | medium | `SignatureValidation` with `requireSignedRoot="false"` |
| LOCAL-META-004 | high | Metadata signing certificate file missing |
| LOCAL-META-005 | high | DFN-AAI metadata validated with an outdated or wrong certificate |
| LOCAL-META-006 | info | No DFN-AAI metadata source configured |
| LOCAL-ACL-001 | high | Admin endpoints (`/idp/status`, reload, resolvertest, …) open to `0.0.0.0/0` or `::/0` |
| LOCAL-ACL-002 | medium | Admin endpoints open to a very large network (IPv4 wider than /16, IPv6 wider than /32) |
| LOCAL-ACL-003 | info | Admin endpoints reachable from a public range (listed for review) |
| LOCAL-ACL-004 | info | State-changing admin function (lockout, revocation, storage, unlock-keys) enabled |
| LOCAL-ACL-005 | info | Admin access policy not evaluated (unknown type or non-CIDR range) |
| LOCAL-LDAP-001 | high | LDAP connection without TLS (`ldap://` with `useStartTLS = false`, or `sslConfig = disabled`); `info` if the directory is on localhost |
| LOCAL-LDAP-002 | medium | LDAP server certificate trusted via the Java `cacerts` (`sslConfig = jvmTrust`) |
| LOCAL-LDAP-003 | medium | `sslConfig = certificateTrust` without an existing `trustCertificates` file |
| LOCAL-LDAP-004 | high | `disableHostnameVerification="true"` on a data connector in `conf/attribute-resolver*.xml` |
| LOCAL-RT-001 | high | Java older than 17 |
| LOCAL-RT-002 | medium | Java release without long-term support (e.g. 22, 23, 24) |
| LOCAL-RT-003 | high | Tomcat or Jetty release cycle past its end of life |
| LOCAL-RT-004 | medium | Container does not match the IdP: IdP 5.2+ needs Tomcat 11+ or Jetty 12.1+ (Servlet 6.1); IdP 5.0/5.1 apparently does not run on Tomcat 11 |
| LOCAL-RT-005 | low | Container older than the newest patch release of its cycle |
| LOCAL-RT-006 | info | Container installed from an OS package (`/usr/share/…`); not officially supported by Shibboleth, and backported fixes are not visible in the version |
| LOCAL-RT-007 | info | Java or container not found, or its version or release cycle not evaluated |

Log levels are resolved from `conf/logback.xml` like logback does: it loads only `conf/idp.properties`, so `idp.loglevel.*` set in other property files has no effect on logging.

LOCAL-ACL evaluates `conf/access-control.xml` together with `idp.<flow>.accessPolicy` (defaults as in IdP 5.3.0). It cannot see restrictions in a front-end web server; a policy name that is not defined denies access, as in the IdP.

LOCAL-LDAP reads the `idp.authn.LDAP.*` and `idp.attribute.resolver.LDAP.*` properties (resolver values default to the authentication ones) and runs whenever an LDAP URL is set, even if no login flow uses LDAP. Connection settings written directly into `attribute-resolver.xml` are not evaluated, except `disableHostnameVerification`. A directory on localhost (the shipped default `ldap://localhost:10389`) gets no trust anchor findings, because its traffic does not leave the host.

LOCAL-RT reads the Java version from the JDK's `release` file, the Tomcat version from `lib/catalina.jar` and the Jetty version from the name of `lib/jetty-server-<version>.jar`. Java end-of-life dates differ by vendor, so an LTS Java gives no finding. The Java found is not necessarily the one the container starts with; check the finding's path and use `--java-home` if needed.

LOCAL-META-005 compares against the SHA-256 fingerprint of the current DFN-AAI metadata signing certificate built into shibbocheck (`6E:FE:08:72:…:3A:A1`, valid 2026-01-27 to 2031-01-26, see https://doku.tid.dfn.de/de:metadata). If DFN rotates the certificate before shibbocheck is updated, this rule reports a false positive; compare the fingerprint on the DFN page.

## Remote checks

`remote` first performs nine TLS handshakes, then sends six read-only `GET` requests to fixed paths under `/idp` on the host of `--url` (its path is ignored), plus one retry for each denied admin endpoint (see REMOTE-HTTP-011). It makes at most one request or handshake per second (a run takes about 15 seconds), uses a 15-second timeout and does not follow redirects. It never calls endpoints that change state (`reload-service`, `reload-metadata`, `mdquery`, `lockout`, `revocation`). The server certificate is validated. If it is invalid, REMOTE-TLS reports it and the GET checks continue without validation, since they send no credentials. If no TLS connection is possible, the run ends with exit code 2.

| Check ID | Severity | Rule |
|---|---|---|
| REMOTE-TLS-001 | high | Server certificate expired, untrusted or not valid for the host name |
| REMOTE-TLS-002 | medium | Server certificate expires in less than 30 days |
| REMOTE-TLS-003 | high | Server certificate chain incomplete (intermediate missing) |
| REMOTE-TLS-004 | low | Extra certificates in the chain (e.g. the root); DFN expects only server and intermediate certificates |
| REMOTE-TLS-005 | high | TLS 1.0 or TLS 1.1 accepted |
| REMOTE-TLS-006 | info | TLS 1.3 not offered |
| REMOTE-TLS-007 | low | TLS 1.2 without `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` or the ECDSA variant (BSI TR-03116-4) |
| REMOTE-TLS-008 | info | Static RSA key exchange accepted (BSI hardening) |
| REMOTE-TLS-009 | info | AES-CBC suite accepted (BSI hardening) |
| REMOTE-TLS-010 | high | RC4 suite accepted |
| REMOTE-TLS-011 | medium | 3DES suite accepted |
| REMOTE-TLS-012 | info | Not tested: SSLv3, DHE suites, individual TLS 1.3 suites, CCM and CBC-SHA384 (Go's TLS client cannot offer them) |
| REMOTE-HTTP-001 | medium | `/idp/status` reachable from this host |
| REMOTE-HTTP-002 | medium | `/idp/profile/admin/metrics` reachable from this host |
| REMOTE-HTTP-003 | low | Software versions in `Server`/`X-Powered-By` headers or on Tomcat/Jetty error pages |
| REMOTE-HTTP-004 | medium | Java stack trace on an error page |
| REMOTE-HTTP-005 | low | No `Strict-Transport-Security` header |
| REMOTE-HTTP-006 | medium | Session cookie (`JSESSIONID`, IdP session) without `Secure` |
| REMOTE-HTTP-007 | low | Session cookie without `HttpOnly` |
| REMOTE-HTTP-008 | info | Session cookie without `SameSite` |
| REMOTE-HTTP-009 | info | No session cookie seen; cookie attributes not checked |
| REMOTE-HTTP-010 | info | Front-end web server (Apache, nginx, …) detected; TLS and header findings belong to it |
| REMOTE-HTTP-011 | high | `/idp/status` or `/idp/profile/admin/metrics` is denied, but reachable when the request carries `X-Forwarded-For: 127.0.0.1` and `Forwarded: for="127.0.0.1"`: the IP access control trusts client-supplied forwarded headers, so `resolvertest` and all other IP-restricted admin flows are exposed too |
| REMOTE-MD-001 | info | IdP metadata not served at `/idp/shibboleth` |
| REMOTE-MD-002 | medium | `http://` endpoint in the IdP metadata |
| REMOTE-CERT-* | as LOCAL-CERT-* | Certificates in the metadata served at `/idp/shibboleth` (the local `metadata/idp-metadata.xml`), same rules and numbers as the local certificate check |

DFN requires `/idp/status` to be open to the institution's network and the DFN monitoring networks. REMOTE-HTTP-001 and -002 are expected when shibbocheck runs from such a host; run it from outside to see what the internet sees. REMOTE-CERT findings refer to `idp-metadata.xml`, which is often left unchanged after a key change. The detail gives the SHA-256 fingerprint, so you can check whether the IdP really uses the certificate (`shibbocheck local`) and whether it is registered in the DFN metadata administration. REMOTE-HTTP-011 also needs an outside host: from inside the trusted network the admin endpoints are already open and no spoofed retry is sent. shibbocheck never requests `resolvertest` itself; it shares the default access policy with `status` and `metrics`. Cookie values are never reported.

The ECP endpoint (`/idp/profile/SAML2/SOAP/ECP`, enabled by default) is not checked. It accepts passwords via HTTP Basic outside the browser login, so it is a target for password guessing, which shibbocheck cannot test without brute force. If you do not need ECP, block the path; otherwise follow DFN and protect it with Basic auth in the web server plus fail2ban (https://doku.tid.dfn.de/de:shibidp:config-ecp, https://doku.tid.dfn.de/de:shibidp:fail2ban).

## Release data

The version checks use Shibboleth's own published data, the same files `bin/plugin.sh` uses: `idp-versions.properties` and `plugins.properties` from https://shibboleth.net/downloads/identity-provider/plugins/. The installed IdP version is read from `dist/idp.installed.version` (fallback: `dist/webapp/WEB-INF/lib/idp-core-<version>.jar`), plugin versions from the jar manifests in `dist/plugin-webapp/WEB-INF/lib`.

- A snapshot is embedded in the binary. Every local run prints the source and date of the data used to stderr, e.g. `release data: embedded, fetched 2026-12-16`.
The runtime check uses the Tomcat and Jetty release cycles from https://endoflife.date (`tomcat.json`, `eclipse-jetty.json`), embedded and refreshed together with the Shibboleth data.

- `--fetch-data` downloads all four files over HTTPS (size-limited and validated). If that fails, shibbocheck warns and uses the snapshot.
- Maintainers refresh the snapshot with `go generate ./internal/releasedata`. A weekly workflow does this and opens a PR when the data changed; close and reopen that PR to start the required checks.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No findings above `info` |
| 1 | At least one finding `low`, `medium`, `high` or `critical` |
| 2 | Tool error: bad arguments, a check could not run, or the TSV file could not be written |

## TSV format

Header row, then one finding per row, tab-separated, in this column order:

```
check_id  mode  severity  target  title  detail  reference
```

- `mode`: `local` or `remote`
- `severity`: `info`, `low`, `medium`, `high`, `critical`
- Tabs, newlines, carriage returns and backslashes inside values are written as `\t`, `\n`, `\r` and `\\`, so every finding stays on one line.

## Releasing (maintainers)

1. Create and push a signed tag: `git tag -s v1.0.0 -m v1.0.0 && git push origin v1.0.0`.
2. The `release` workflow tests, builds and creates a **draft** release with the archives and `SHA256SUMS`. GitHub holds no signing key.
3. Run `scripts/sign-release.sh v1.0.0`. It verifies the tag signature, rebuilds the tag in a temporary worktree with the Go version from `go.mod`, downloads the draft, and signs only if both `SHA256SUMS` are byte-identical. It then uploads `SHA256SUMS.asc` and publishes the release. The key is taken from `SIGNING_KEY` or `git config user.signingkey`.

If the script reports a difference, the release stays a draft. Do not sign it; find out why the builds differ.

## License

Copyright (C) 2026 Steffen Fritz

shibbocheck is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (`AGPL-3.0-or-later`). It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

If you distribute a modified version, or let others use it over a network (for example as a scanning service), you must offer them its source code under the same license.
