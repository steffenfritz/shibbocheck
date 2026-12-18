# Tasks

## 1. Request layer

- [x] 1.1 Implement `remoteGet` with `remoteClient`, `remoteDelay`, shared spacing, 1 MiB limit, no redirects, User-Agent; verify with httptest tests for GET-only/user agent, a redirect returned as is, body truncation, an unreachable host (error names URL) and spacing with a small delay

## 2. REMOTE-HTTP

- [x] 2.1 Implement 001/002 (status and metrics); verify open status with version, error page (none), non-200 (none), metrics JSON (medium), metrics HTML (none)
- [x] 2.2 Implement 003/004 (banners, stack traces); verify Tomcat error page, `X-Powered-By`, `Server: Apache` without version (none), stack trace on SSO path
- [x] 2.3 Implement 005–009 (HSTS, cookies); verify no HSTS (low), HSTS with `max-age=0` (low), insecure `JSESSIONID` (006 + 008), `__Host-shib_idp_session` with all attributes (none), no cookies (009), and that no finding contains a cookie value
- [x] 2.4 Implement 010 (front-end); verify `Server: Apache` (info), `Via` (info), `Server: Apache-Coyote/1.1` (none)

## 3. REMOTE-MD

- [x] 3.1 Add `remoteCertRules`, a wrapper that relabels `certRules` findings as remote; verify local cert tests still pass
- [x] 3.2 Implement metadata retrieval, certificate extraction and endpoint rule; verify 404 (001), HTML body (001), expired signing cert (REMOTE-CERT-002 critical), shared signing/encryption cert reported once, `http://` SSO endpoint (002)

## 4. Wiring and docs

- [x] 4.1 Register `REMOTE-HTTP` and `REMOTE-MD` in `checks.Remote`; README section for remote mode with the rules; verify with a `RunAll(Remote)` test against an httptest IdP that gives REMOTE-HTTP-001, and a `run()` test against a closed port that gives exit code 2 (exit code and TSV mapping are already covered by the CLI tests)

## 5. Integration

- [x] 5.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-remote-http-checks`.
