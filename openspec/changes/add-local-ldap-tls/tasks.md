# Tasks

## 1. LDAP TLS check (LOCAL-LDAP)

- [x] 1.1 Implement effective connection settings for authn and resolver (fallback, `%{}` expansion, defaults, dedup when equal); verify with tests for no LDAP URL (no findings), resolver inheriting via `%{idp.authn.LDAP.ldapURL}` (reported once) and a split-off resolver
- [x] 1.2 Implement LOCAL-LDAP-001 incl. multiple URLs and loopback downgrade; verify with tests for the DFN example (none), `ldap://` + `useStartTLS=false` (high), `ldap://` with default StartTLS (none), `sslConfig=disabled` (high) and `ldap://localhost:10389` (info)
- [x] 1.3 Implement LOCAL-LDAP-002 and 003 with `idp.ResolvePath`; verify with tests for `jvmTrust` (medium), missing `trustCertificates` (medium), non-existent file (medium, path named) and `keyStoreTrust` (none)
- [x] 1.4 Implement LOCAL-LDAP-004 over `conf/attribute-resolver*.xml`; verify with tests for a connector with `disableHostnameVerification="true"` (high, id named) and a missing file (none)

## 2. Wiring and docs

- [x] 2.1 Register `LOCAL-LDAP` in `checks.Local` and add the rules to the README; verify with a `run()` test where a plain `ldap://` URL gives exit code 1 and `LOCAL-LDAP-001` in the TSV, and that no finding contains the bind password from `secrets.properties`

## 3. Integration

- [x] 3.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-local-ldap-tls`.
