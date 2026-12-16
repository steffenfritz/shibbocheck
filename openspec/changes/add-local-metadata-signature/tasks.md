# Tasks

## 1. Metadata check (LOCAL-META)

- [x] 1.1 Implement the provider scan (skip `ChainingMetadataProvider`, collect `SignatureValidation` filters at any depth, remote/local and DFN classification) with LOCAL-META-001/002/006; verify with tests for the verbatim DFN provider XML without the filter (high), a `FilesystemMetadataProvider` without a filter (info), a filter nested in a `Chaining` filter (no finding), a commented-out provider (ignored), only local providers (006 info) and a missing file (no findings)
- [x] 1.2 Implement `%{name}` placeholder expansion and LOCAL-META-003/004; verify with tests for `requireSignedRoot="false"` (medium), a missing `certificateFile` (high naming the path) and a `%{idp.home}` path that exists (no finding)
- [x] 1.3 Implement the SHA-256 fingerprint rule LOCAL-META-005 with the DFN constant; verify with tests for a matching generated certificate (fingerprint var overridden, no finding), a different certificate (high with both fingerprints) and a non-PEM file (high), and a unit test that the constant equals the published colon-separated value
- [x] 1.4 Treat certificate-only PEM files in `credentials/` as public in `permTargets` (MODIFIED `local-permissions`); verify with tests for a cert-only `dfn-aai.pem` at `0644` (no finding) and a cert+key `combined.pem` at `0644` (LOCAL-PERM-001)

## 2. Wiring and docs

- [x] 2.1 Register `LOCAL-META` in `checks.Local`; verify with a `run()` test on a generated IdP home whose DFN provider lacks the filter: exit code 1 and `LOCAL-META-001` in the TSV
- [x] 2.2 Add the rules to the README rule table, with a note that the DFN fingerprint is built in; verify the shipped 5.3.0 `metadata-providers.xml` plus the verbatim DFN provider and the real `dfn-aai.pem` yield no LOCAL-META finding above info

## 3. Integration

- [x] 3.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-local-metadata-signature`.
