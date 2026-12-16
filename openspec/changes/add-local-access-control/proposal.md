# Proposal

## Why

The IdP's administrative endpoints (`/idp/status`, reload, resolvertest, dumpconfig, mdquery, metrics, and the state-changing lockout, revocation, storage and unlock-keys flows) are protected only by named access-control policies. The status page and dumpconfig reveal versions, configuration and metadata sources. Resolvertest shows which attributes are released to which SP. A policy that allows too wide an IP range exposes this to the network. This is local check 7 from CLAUDE.md.

## What Changes

- New local check `LOCAL-ACL`. It resolves which policy protects each admin flow (`idp.<flow>.accessPolicy`, falling back to the IdP 5.3.0 defaults) and evaluates the IP ranges of those policies in `conf/access-control.xml`:
  - range `0.0.0.0/0` or `::/0`: `high`
  - IPv4 range wider than `/16` or IPv6 wider than `/32`: `medium`
  - any other public (non-loopback, non-private) range: `info`
  - lockout, revocation, storage or unlock-keys enabled through a defined policy: `info`
  - a policy used by an admin flow that cannot be evaluated: `info`
- The check is added to the local check list.

Out of scope: whether a front-end web server additionally blocks these paths. The local check cannot see that; the remote mode will test reachability.

## Capabilities

### New Capabilities
- `local-access-control`: rules for the access policies that protect the IdP's administrative endpoints.

### Modified Capabilities
None.

## Impact

- New code in `internal/checks/`, reusing `scanXML`, `attrValue`, `expandProps` and the SpEL list parsing.
- Default IdP 5.3.0 installs (loopback only) get no finding.
- Still standard library only (`net/netip`).
