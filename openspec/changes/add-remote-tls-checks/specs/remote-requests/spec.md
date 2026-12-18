## MODIFIED Requirements

### Requirement: Rate and size limits
Remote checks SHALL wait at least one second between requests, counting TLS handshakes of the TLS check as requests, use a 15-second timeout per request, read at most 1 MiB of each response body, and send the `User-Agent` `shibbocheck`.

#### Scenario: Request spacing
- **WHEN** a remote run sends six requests
- **THEN** consecutive requests are at least one second apart

#### Scenario: Handshake spacing
- **WHEN** the TLS check performs nine handshakes
- **THEN** consecutive handshakes are at least one second apart

### Requirement: Redirects and certificates
Remote checks SHALL NOT follow redirects; a redirect response SHALL be evaluated as returned. TLS certificates SHALL be validated against the system trust store. If the TLS check in the same run has reported the server certificate as invalid (REMOTE-TLS-001 or REMOTE-TLS-003), the HTTP and metadata checks SHALL skip certificate validation. Checks that send credentials SHALL never skip it.

#### Scenario: Status redirected to login
- **WHEN** `/idp/status` answers `302` to another location
- **THEN** the redirect is not followed and the status page counts as not reachable

#### Scenario: Self-signed server certificate
- **WHEN** the server uses a self-signed certificate
- **THEN** REMOTE-TLS-001 is reported and the HTTP and metadata checks still run and report their findings
