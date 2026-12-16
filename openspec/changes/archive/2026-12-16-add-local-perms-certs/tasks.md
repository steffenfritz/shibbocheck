# Tasks

## 1. IdP configuration reader

- [x] 1.1 Add `internal/idp` with a properties parser (`=`/`:` separators, `#`/`!` comments, backslash continuation); verify with table tests including a continued line and a comment
- [x] 1.2 Add `Credentials(idpHome)` resolving signing, encryption and optional `encryption.2` paths with `%{idp.home}` substitution and defaults, loading `idp.properties`, then `idp.additionalProperties`, then `conf/**/*.properties` if `idp.searchForProperties` is true (first definition wins); verify with tests for set paths, defaults, a path from another property file, precedence of `idp.properties`, missing `idp.properties` (error) and an unknown placeholder (error naming the property)
- [x] 1.3 Add the `credentials.xml` scanner reporting which key references carry a non-empty `privateKeyPassword` (`privateKeyResource`/`privateKey` attributes and `<property>` forms); verify with tests using the shipped 5.3.0 `credentials.xml` structure, both forms, a placeholder reference and a path reference

## 2. Test fixture helpers

- [x] 2.1 Add a test-only helper that generates RSA (2048, 3072) and ECDSA (P-256) keys once per test binary and writes self-signed or CA-signed certificates and PEM keys (plain or encrypted marker) into a temp IdP home; verify with a self-test that the generated pair parses and matches

## 3. Permission check (LOCAL-PERM)

- [x] 3.1 Implement the covered-file list (configured keys, `credentials/` dir and its non-public files, `credentials.xml` only with a password); verify with a test that `*.crt` and `sealer.kver` are excluded and a missing file is skipped
- [x] 3.2 Implement the Unix rules LOCAL-PERM-001/002/003 including suppression of 003 when 001/002 fired; verify with tests for modes `0644`, `0640`, `0600`, a `0775` directory and a `0644` `credentials.xml` with password (skipped on Windows)
- [x] 3.3 Implement the Windows variant returning only LOCAL-PERM-004; verify `GOOS=windows go vet ./...` and `GOOS=windows go build ./...` succeed

## 4. Certificate check (LOCAL-CERT)

- [x] 4.1 Implement file loading: missing file → LOCAL-CERT-001, unreadable file → check error with a root/IdP-user hint, deduplication of shared files; verify with tests for a missing cert and a shared signing/encryption file producing one finding per rule
- [x] 4.2 Implement PEM format rules (LOCAL-CERT-006): first line, trailing whitespace including CRLF, DER detection; verify with one test per violation and a clean file
- [x] 4.3 Implement expiry and validity period (LOCAL-CERT-002/003) with the injectable clock; verify with tests at expired, 20, 60 and 200 days, and for a 3650-day certificate
- [x] 4.4 Implement key rules: self-signed RSA < 3072 (004), BSI RSA/ECDSA size (009), PKCS#1 v1.5 signature (010), Let's Encrypt issuer (005); verify with tests for a self-signed 2048 key, a CA-signed 2048 key (only info) and an issuer `Let's Encrypt`
- [x] 4.5 Implement encrypted-key detection with the `credentials.xml` lookup (007) and the key/cert match (008); verify with tests for encrypted without password, encrypted with password, legacy `Proc-Type` and a mismatched pair

## 5. Wiring and docs

- [x] 5.1 Register `LOCAL-PERM` and `LOCAL-CERT` in `checks.Local`; verify with a `run()` test on a generated IdP home that has one expired certificate: exit code 1 and the TSV contains `LOCAL-CERT-002`
- [x] 5.2 Update `README.md` (status line, list of local checks and rule IDs, note on running as root or the IdP user); verify the documented command runs against a generated IdP home

## 6. Integration

- [x] 6.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-local-perms-certs` so `local-permissions` and `local-certificates` become main specs.
