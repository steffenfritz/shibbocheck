# remote-requests Specification

## Purpose

Defines how remote checks talk to the IdP: read-only GET requests to fixed paths, a low request rate, size and time limits, no redirects and validated certificates, so a scan never changes the IdP's state or burdens it.

## Requirements

### Requirement: Read-only requests
Remote checks SHALL send only HTTP `GET` requests to a fixed list of paths on the host and port of `--url` (the URL's path is ignored). They SHALL NOT request paths that change IdP state, such as `reload-service`, `reload-metadata`, `mdquery`, `lockout` or `revocation`.

#### Scenario: Fixed paths
- **WHEN** `shibbocheck remote --url https://idp.example.org/some/path` runs
- **THEN** only `GET` requests to `https://idp.example.org/idp/…` paths from the fixed list are sent

### Requirement: Rate and size limits
Remote checks SHALL wait at least one second between requests, use a 15-second timeout per request, read at most 1 MiB of each response body, and send the `User-Agent` `shibbocheck`.

#### Scenario: Request spacing
- **WHEN** a remote run sends six requests
- **THEN** consecutive requests are at least one second apart

### Requirement: Redirects and certificates
Remote checks SHALL NOT follow redirects; a redirect response SHALL be evaluated as returned. TLS certificates SHALL be validated against the system trust store.

#### Scenario: Status redirected to login
- **WHEN** `/idp/status` answers `302` to another location
- **THEN** the redirect is not followed and the status page counts as not reachable

### Requirement: Network errors
If a request fails at the network or TLS level, the remote check SHALL return an error naming the URL, so the run exits with code 2.

#### Scenario: Host unreachable
- **WHEN** the IdP host does not accept connections
- **THEN** stderr names the URL and the exit code is 2
