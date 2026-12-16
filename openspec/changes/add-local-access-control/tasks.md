# Tasks

## 1. Access control check (LOCAL-ACL)

- [x] 1.1 Implement the flow table and policy resolution (`idp.<flow>.accessPolicy` via `idp.LoadProperties`, 5.3.0 defaults, undefined name = denied); verify with tests for the shipped configuration (no findings) and `idp.status.accessPolicy = Nobody` (no findings)
- [x] 1.2 Implement `access-control.xml` parsing (entries in `shibboleth.AccessControlPolicies`, IP/predicate/unknown type, SpEL list, `<property>`/`<value>` forms, `%{}` expansion); verify with tests for the shipped file, a `<property><list><value>` variant, a predicate policy and a missing file
- [x] 1.3 Implement range classification and LOCAL-ACL-001/002/003/005 with one finding per (policy, range) listing the flows; verify with tests for `0.0.0.0/0` (high, all six default flows listed), `::/0` (high), `10.0.0.0/8` (medium), `192.0.2.0/24` (info), `192.168.10.0/24` (none), an unused open policy (none) and `192.0.2.10` without prefix (005)
- [x] 1.4 Implement LOCAL-ACL-004 for lockout, revocation, storage and unlock-keys; verify with tests for `idp.lockout.accessPolicy = AccessByIPAddress` (info) and the default `AccessDenied` (none)

## 2. Wiring and docs

- [x] 2.1 Register `LOCAL-ACL` in `checks.Local`, confirm the IdP5 wiki reference URLs, and add the rules to the README; verify with a `run()` test where `0.0.0.0/0` gives exit code 1 and `LOCAL-ACL-001` in the TSV, and with the binary against the shipped 5.3.0 config (no LOCAL-ACL finding)

## 3. Integration

- [x] 3.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-local-access-control`.
