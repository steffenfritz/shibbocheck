# Tasks

## 1. Placeholders

- [x] 1.1 Extend `expandProps` with `%{name:default}` and bounded re-expansion of substituted values; verify with unit tests for set/unset with default, nested `%{idp.home}`, unknown name without default (kept) and a self-reference (terminates)

## 2. LDAP rules

- [x] 2.1 Treat `trustCertificates = undefined` as unset and skip LOCAL-LDAP-002/003 for all-loopback connections; verify with a test using the verbatim shipped IdP 5.3.0 `ldap.properties` as fixture (no findings) and a loopback `jvmTrust` case (no finding)

## 3. Integration

- [x] 3.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive fix-ldap-default-config`.
