# Design

## Facts (verified in the IdP 5.3.0 distribution)

- `conf/admin/admin.properties` and `conf/admin-system.xml`: `status`, `metrics` and `resolvertest` all default to access policy `AccessByIPAddress`. `conf/access-control.xml` defines `AccessByIPAddress` as `127.0.0.1/32` + `::1/128`. The policy compares the client address the IdP sees, so a reverse proxy or Jetty that trusts `X-Forwarded-For`/`Forwarded` lets that address be spoofed (the CSBW trust-boundary bug).
- `CheckAccess` raises `AccessDenied` on a failed policy, which renders an error view, not a stable HTTP status across setups. So "reachable" must be judged by a positive success marker, not by the status code.

## Decisions

- **Prove it via status/metrics, never touch resolvertest.** All three share the default policy, so if the IP check can be bypassed for `status`/`metrics` it can be bypassed for `resolvertest` too. Probing `resolvertest` (an attribute-dump tool) risks personal data and has no reliable success marker, so the check stays away from it and only names it in the finding.
- **"Reachable" = the existing success markers.** `/idp/status`: body has `### Identity Provider Information` or `idp_version:`. `/idp/profile/admin/metrics`: a JSON object body. These already drive REMOTE-HTTP-001/002, so the bypass reuses them and does not depend on the denial status code.
- **Spoofed retry only when the plain request was denied.** If the plain request is already reachable (REMOTE-HTTP-001/002 fired), the host is inside the trusted range and the spoof proves nothing, so it is skipped. This also keeps the request count low: at most two extra GETs, only from outside.
- **Both header forms.** Send `X-Forwarded-For: 127.0.0.1` and `Forwarded: for="127.0.0.1"` together, since customizers read one or the other. `127.0.0.1` is chosen because it is the shipped default range.
- **Severity high.** A demonstrated bypass grants real access to admin diagnostics; DFN requires these endpoints restricted to trusted IPs. This is a concrete exploitable misconfiguration, not a BSI-only hardening hint.

## Limitation (stated in the finding and README)

The bypass is only observable when shibbocheck runs from outside the trusted network. From inside, the plain request already succeeds and no spoof is attempted. shibbocheck also cannot see whether Jetty binds to loopback or which upstream the proxy trusts; the comparison measures only the externally visible effect.
