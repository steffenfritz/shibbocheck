# Design

## Context

See proposal.md for motivation and specs/local-access-control for the rules. Verified against IdP 5.3.0 (`idp-conf-impl-5.3.0.jar`, `shib-security-9.3.0.jar`):

- `conf/access-control.xml` defines `<util:map id="shibboleth.AccessControlPolicies">` with `<entry key="AccessByIPAddress"><bean parent="shibboleth.IPRangeAccessControl" p:allowedRanges="#{ {'127.0.0.1/32', '::1/128'} }"/></entry>`. Commented-out examples use `shibboleth.PredicateAccessControl` (by user or attribute). The comment says ranges "MUST be CIDR network expressions".
- `admin-system.xml` assigns each admin flow `p:policyName="%{idp.<flow>.accessPolicy:<default>}"`. Defaults are `AccessByIPAddress` for status, reload (service and metadata), resolvertest, dumpconfig, mdquery and metrics; `AccessByAdminUser` for hello; and `AccessDenied` for lockout, revocation, storage and unlock-keys. `conf/admin/admin.properties` lists these properties, all commented out.
- `BasicAccessControlService` logs "No policy named '{}' found, returning default denial policy". So an undefined name means denied.

## Goals / Non-Goals

**Goals:**
- Evaluate the effective protection of each admin flow from the files the IdP uses.

**Non-Goals:**
- Front-end web server rules (Apache/nginx/Jetty), which are covered by remote mode later.
- Judging whether a public range belongs to the institution. Those ranges are only listed (`info`).
- Predicate policies (user or attribute) beyond recognizing them.
- `metrics.xml` details and per-flow `authenticated` / `nonBrowserSupported` flags.

## Decisions

### Flow table
A fixed Go table of `{flow, property, default}` for the eleven flows above. The table mirrors `admin-system.xml` of 5.3.0. Shortcut: flows added in later IdP versions are not known. Upgrade when the shipped `admin-system.xml` changes.

### Policy parsing
Token scan of `conf/access-control.xml` with `scanXML`. Inside the `util:map` with id `shibboleth.AccessControlPolicies`, each `<entry key>` opens a policy record:
- The type comes from the first `bean` child's `parent` or `class`. If it contains `IPRangeAccessControl`, it is an IP policy. If it contains `PredicateAccessControl`, it is a predicate policy. Anything else (e.g. `value-ref`, custom class) is unknown.
- Ranges come from the `allowedRanges` attribute (SpEL `#{ {'a','b'} }` via the existing quoted-string parser; a plain comma-separated value is also accepted), or from a `<property name="allowedRanges">` with `<value>` children (text) or a `value` attribute.
- `%{name}` placeholders are expanded with `expandProps`.

A missing `access-control.xml` means an empty policy map, so all flows are denied and there are no findings.

### Classification
`netip.ParsePrefix` (after `strings.TrimSpace`). A parse error gives LOCAL-ACL-005. Then, in this order, first match wins:
1. `Bits() == 0` → LOCAL-ACL-001 high
2. IPv4 and `Bits() < 16`, or IPv6 and `Bits() < 32` → LOCAL-ACL-002 medium
3. `Addr()` is not loopback, private (`IsPrivate`, which covers RFC 1918 and ULA `fc00::/7`) or link-local → LOCAL-ACL-003 info
4. otherwise no finding

So `10.0.0.0/8` is medium (wide), even though it is private. A wide private network is still a large audience for the status page.

### Findings
One finding per (policy, range). The target is `conf/access-control.xml (policy <name>)`. The detail names the range and the flows using the policy, sorted. LOCAL-ACL-004 gives one finding per state-changing flow whose policy is defined. LOCAL-ACL-005 gives one finding per used policy that cannot be evaluated.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-ACL-001 | high | admin policy allows `0.0.0.0/0` or `::/0` |
| LOCAL-ACL-002 | medium | admin policy allows IPv4 wider than /16 or IPv6 wider than /32 |
| LOCAL-ACL-003 | info | admin policy allows a public range |
| LOCAL-ACL-004 | info | lockout, revocation, storage or unlock-keys enabled |
| LOCAL-ACL-005 | info | admin policy not evaluated (unknown type or invalid range) |

References: the IdP5 wiki AccessControlConfiguration page and AdministrativeConfiguration. The exact URLs are to be confirmed during implementation. Until then, the IdP5 overview.

## Risks / Trade-offs

- [Admin flows added in later IdP versions are not checked] → Documented shortcut. The flow table is small and easy to extend.
- [Policies defined outside the `util:map`, e.g. via `<ref>`] → Reported as not evaluated (LOCAL-ACL-005), never as safe.
- [A wide private range (`10.0.0.0/8`) gives medium even though it is internal] → Intended: the decision was "IPv4 wider than /16 → medium". The finding text says the network is large, not that it is public.
