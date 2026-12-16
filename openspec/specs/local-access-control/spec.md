# local-access-control Specification

## Purpose

Checks that the IdP's administrative endpoints are protected by access policies that do not open them to wide or public networks, and makes enabled state-changing admin functions visible.

## Requirements

### Requirement: Policy per admin flow
The check SHALL determine the policy name of each admin flow from `idp.<flow>.accessPolicy`. Without the property it SHALL use the IdP 5.3.0 default: `AccessByIPAddress` for status, reload, resolvertest, dumpconfig, mdquery and metrics; `AccessByAdminUser` for hello; and `AccessDenied` for lockout, revocation, storage and unlock-keys. A policy name not defined in `conf/access-control.xml` SHALL count as denied, as the IdP does.

#### Scenario: Shipped configuration
- **WHEN** `access-control.xml` is the IdP 5.3.0 default (`AccessByIPAddress` = `127.0.0.1/32`, `::1/128`) and no `accessPolicy` property is set
- **THEN** no finding is produced

#### Scenario: Undefined policy
- **WHEN** `idp.status.accessPolicy = Nobody` and no policy `Nobody` is defined
- **THEN** status counts as denied and produces no finding

### Requirement: IP range evaluation
For each IP-range policy used by at least one admin flow, every allowed range SHALL be classified. `0.0.0.0/0` or `::/0` SHALL produce a `high` finding. An IPv4 prefix shorter than 16 or an IPv6 prefix shorter than 32 SHALL produce a `medium` finding. Any other range outside loopback, private and link-local address space SHALL produce an `info` finding. Each range SHALL be reported once per policy and SHALL list the flows using it.

#### Scenario: Open to everyone
- **WHEN** `AccessByIPAddress` allows `0.0.0.0/0`
- **THEN** one `high` finding lists the range and the flows status, reload, resolvertest, dumpconfig, mdquery and metrics

#### Scenario: Very wide network
- **WHEN** a used policy allows `10.0.0.0/8`
- **THEN** a `medium` finding is produced, because the prefix is shorter than `/16`

#### Scenario: Institutional public network
- **WHEN** a used policy allows `192.0.2.0/24`
- **THEN** an `info` finding lists the public range

#### Scenario: Private admin network
- **WHEN** a used policy allows `192.168.10.0/24`
- **THEN** no finding is produced

#### Scenario: Unused policy
- **WHEN** a policy allowing `0.0.0.0/0` is defined but no admin flow uses it
- **THEN** no finding is produced

### Requirement: State-changing admin functions
If lockout, revocation, storage or unlock-keys is assigned a policy that is defined in `access-control.xml`, the check SHALL produce an `info` finding naming the flow and the policy.

#### Scenario: Lockout enabled
- **WHEN** `idp.lockout.accessPolicy = AccessByIPAddress`
- **THEN** an `info` finding names lockout and `AccessByIPAddress`

### Requirement: Unevaluable policies
A policy used by an admin flow whose ranges cannot be parsed as CIDR, or whose type is neither an IP-range nor a predicate policy, SHALL produce an `info` finding that it was not evaluated. Predicate policies (by user or attribute) SHALL produce no finding.

#### Scenario: Range without prefix length
- **WHEN** a used policy allows `192.0.2.10` without `/32`
- **THEN** an `info` finding states that the range could not be evaluated
