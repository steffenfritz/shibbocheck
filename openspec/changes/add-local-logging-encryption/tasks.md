# Tasks

## 1. Logback resolution

- [x] 1.1 Add `idp.LogLevels(idpHome)` with `<variable file>`, `<variable name value>`, `<logger>`, `<root>` handling and `${name}` / `${name:-default}` substitution including nested defaults; verify with tests for the shipped 5.3.0 structure (all INFO, history 180), a level from `idp.properties`, a hard-coded TRACE, a nested default and a missing logback.xml (error naming the file)

## 2. Logging check (LOCAL-LOG)

- [x] 2.1 Implement LOCAL-LOG-001/002 including root inheritance for missing loggers; verify with tests for `idp.loglevel.encryption = DEBUG` (two high findings), `idp.loglevel.idp = DEBUG` (one low), root on DEBUG with `PROTOCOL_MESSAGE` removed (high), and shipped defaults (none)
- [x] 2.2 Implement LOCAL-LOG-003; verify with tests for 180 (info), 7 (none) and a non-numeric value (none)

## 3. Encryption check (LOCAL-ENC)

- [x] 3.1 Implement LOCAL-ENC-001/002/005 from `idp.encryption.config`; verify with tests for GCM (none), CBC (medium), missing (low) and a custom bean name (info)
- [x] 3.2 Implement the `relying-party.xml` scan for LOCAL-ENC-003 and the global case of LOCAL-ENC-001; verify with tests for the DFN `RelyingPartyByName` snippet, the DFN `RelyingPartyByTag` snippet, CBC on `shibboleth.DefaultRelyingParty` (medium), and a missing file (none)
- [x] 3.3 Implement the `metadata-providers.xml` order rule LOCAL-ENC-004; verify with tests for wrong order (medium), correct order (none) and a missing file (none)
- [x] 3.4 Report CBC `Algorithm` metadata filters as LOCAL-ENC-003 with their entity IDs; verify with tests for the DFN filter with two entities (one info naming both), a GCM filter (none) and a CBC filter nested in a `Chaining` filter (reported)

## 4. Wiring and docs

- [x] 4.1 Register `LOCAL-LOG` and `LOCAL-ENC` in `checks.Local`; verify with a `run()` test on a generated IdP home with `idp.loglevel.messages = DEBUG` that exits 1 and has `LOCAL-LOG-001` in the TSV
- [x] 4.2 Add the new rules to the README rule table; verify the documented command runs against a generated IdP home

## 5. Integration

- [x] 5.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-local-logging-encryption`.
