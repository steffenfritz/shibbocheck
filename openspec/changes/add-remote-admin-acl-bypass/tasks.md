## 1. Check

- [x] 1.1 `remotehttp.go`: after the plain probes, for `/idp/status` and `/idp/profile/admin/metrics` that were not reachable, send one repeat `remoteGet` with `X-Forwarded-For: 127.0.0.1` and `Forwarded: for="127.0.0.1"` (extend `remoteGet` or add a header-carrying variant)
- [x] 1.2 Reuse the REMOTE-HTTP-001/002 reachability markers to judge the repeat response; on bypass emit REMOTE-HTTP-011 (`high`) naming the endpoint, the forwarded-header trust, the front-end fix and the resolvertest/admin-flow consequence
- [x] 1.3 Reference: Shibboleth AdministrativeConfiguration (`refShibAdmin`); the CSBW warning has no stable URL, so it is named in the code comment and CLAUDE.md

## 2. Tests

- [x] 2.1 `httptest` server whose `/idp/status` (and `/idp/profile/admin/metrics`) returns the error page unless `X-Forwarded-For: 127.0.0.1` is set, then the success body: expect REMOTE-HTTP-011
- [x] 2.2 Server that ignores the header (always denied): no REMOTE-HTTP-011, and no spoofed request when the plain one already succeeds
- [x] 2.3 Assert the retries carry both forwarded headers (spacing comes from `remoteGet`, covered by `TestRemoteGet`)

## 3. Docs

- [x] 3.1 README: REMOTE-HTTP-011 row and the "run from outside the trusted network" note; update the request-count/run-time wording
- [x] 3.2 CLAUDE.md (local): note the forwarded-header bypass under remote check 1
- [x] 3.3 `go vet ./...`, `go test ./...`, `openspec validate add-remote-admin-acl-bypass`
