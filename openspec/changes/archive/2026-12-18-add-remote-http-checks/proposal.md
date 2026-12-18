# Proposal

## Why

The remote mode exists only as a skeleton: `shibbocheck remote --url` validates the URL but runs no checks. An IdP can leak information to anyone on the network even when its local configuration looks right: a status page open to the world, version banners, stack traces, missing HSTS or insecure session cookies, or outdated certificates in its published metadata. This is the first of three remote changes (this one: HTTP; then TLS; then authenticated ECP checks) and covers remote items 1 (unauthenticated leaks), 4 (security headers) and 5 (front-end proxy) from CLAUDE.md.

## What Changes

- A shared, read-only HTTP layer for remote checks: GET only, a fixed list of paths, at most one request per second, timeouts, size limits, no redirects followed, certificate validation on.
- New remote check `REMOTE-HTTP`:
  - `/idp/status` or `/idp/profile/admin/metrics` reachable: `medium`, with the hint that this is fine if the checking host is in the admin network or DFN monitoring network
  - version in `Server`/`X-Powered-By` headers or on error pages: `low`
  - Java stack trace on an error page: `medium`
  - no HSTS: `low`
  - session cookie without `Secure`: `medium`, without `HttpOnly`: `low`, without `SameSite`: `info`; no session cookie seen: `info`
  - front-end web server (Apache, nginx, …) detected: `info`
- New remote check `REMOTE-MD` for `/idp/shibboleth`:
  - the same certificate rules as local mode for the certificates in the metadata (`REMOTE-CERT-*`)
  - endpoints with `http://`: `medium`
  - metadata not served: `info`
- Both checks are registered in the remote check list.

Out of scope: TLS protocols and cipher suites (next change), ECP login and `--user` (third change), `--fetch-data` in remote mode (no remote check uses release data yet), and IdPs deployed under a context path other than `/idp`.

## Capabilities

### New Capabilities
- `remote-requests`: how remote checks talk to the IdP (read-only, rate-limited, fixed paths).
- `remote-exposure`: information leaks, security headers, session cookies and front-end detection seen over HTTP.
- `remote-metadata`: rules for the IdP's published metadata at `/idp/shibboleth`.

### Modified Capabilities
None. The `cli` remote mode requirement already covers running registered remote checks.

## Impact

- New code in `internal/checks/` (`remote.go`, `remotehttp.go`, `remotemd.go`); `certRules` gets a mode/prefix parameter so the remote check can reuse it.
- `checks.Remote` is no longer empty, so `shibbocheck remote` makes network requests (6 per run).
- Tests use `httptest.NewTLSServer`; no tests against real IdPs.
- Still standard library only.
