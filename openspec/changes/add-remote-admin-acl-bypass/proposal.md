# Proposal

## Why

On 2026-11-11 the CSBW warned about a trust-boundary error in Shibboleth IdP setups behind a reverse proxy: administrative diagnostic endpoints such as `/idp/profile/admin/resolvertest` are protected only by IP-based access control, but the proxy or Jetty trusts a client-supplied `X-Forwarded-For`/`Forwarded` header. An attacker spoofs a trusted source address (e.g. `127.0.0.1`) and reaches the endpoint. With `resolvertest` and `unfiltered=true` this exposes a user's attributes and enables user enumeration.

This is not a product bug but an operations/proxy misconfiguration. The IdP's own default proves the exposure: `status`, `metrics` and `resolvertest` all default to the access policy `AccessByIPAddress` with `127.0.0.1/32` and `::1/128` (verified in the 5.3.0 distribution, `conf/admin/admin.properties`, `conf/admin-system.xml`, `conf/access-control.xml`). shibbocheck already reports these admin endpoints as reachable (REMOTE-HTTP-001/002); it should also detect when their IP access control can be bypassed with a spoofed forwarded header.

## What Changes

- New finding `REMOTE-HTTP-011` (`high`): the IP access control of an admin endpoint is bypassable by a client-supplied `X-Forwarded-For`/`Forwarded` header.
- The check requests `/idp/status` and `/idp/profile/admin/metrics` a second time, with `X-Forwarded-For: 127.0.0.1` and `Forwarded: for="127.0.0.1"`, **only when the first (plain) request was not reachable**. If the spoofed request then becomes reachable (same success markers as REMOTE-HTTP-001/002), REMOTE-HTTP-011 fires. The finding states that `resolvertest` and every other IP-restricted admin flow are exposed the same way, and that the front end must discard incoming `Forwarded`/`X-Forwarded-*` headers.
- Because `status`/`metrics` share the default policy with `resolvertest`, the bug is proven without ever requesting `resolvertest`: no attribute resolution, no personal data.
- README: the new rule row and a note that the bypass is only observable when shibbocheck runs from outside the trusted network.

Out of scope: requesting `resolvertest` or any endpoint that resolves attributes; testing which IPs the proxy actually trusts; detecting whether Jetty is bound to loopback (not visible remotely); brute force or repeated spoof attempts.

## Capabilities

### Modified Capabilities
- `remote-exposure`: adds the forwarded-header bypass rule and the conditional second request to the admin endpoints.

## Impact

- `internal/checks/remotehttp.go`: a second, spoofed probe of the two admin endpoints when the plain one was denied, reusing `remoteGet` (one extra request each, at most two per run) and the existing reachability markers.
- `CLAUDE.md` (local): note the forwarded-header bypass under remote check 1.
- Tests use `httptest` servers whose access decision depends on `X-Forwarded-For`; no tests against real IdPs.
