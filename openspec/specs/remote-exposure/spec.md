# remote-exposure Specification

## Purpose

Reports what anyone who can reach the IdP over HTTP can learn or exploit: reachable admin endpoints, version banners, stack traces, missing HSTS, insecure session cookies, and whether a front-end web server owns the TLS and header configuration.

## Requirements

### Requirement: Requested paths
The check SHALL request `/idp/`, `/idp/status`, `/idp/profile/admin/metrics`, `/idp/profile/SAML2/Redirect/SSO?SAMLRequest=shibbocheck` (an invalid request that triggers the IdP error page) and `/idp/shibbocheck-not-found` (a container error page), and evaluate all responses.

#### Scenario: Requests per run
- **WHEN** the check runs
- **THEN** exactly these five paths are requested

### Requirement: Admin endpoints reachable
A `200` response from `/idp/status` whose body contains `### Identity Provider Information` or `idp_version:` SHALL produce a `medium` finding (REMOTE-HTTP-001). A `200` response from `/idp/profile/admin/metrics` with a JSON object body SHALL produce a `medium` finding (REMOTE-HTTP-002). Both findings SHALL state that this is expected if the checking host is in the IdP's admin network or the DFN monitoring network.

#### Scenario: Status open
- **WHEN** `/idp/status` returns `200` with `idp_version: 5.3.0`
- **THEN** a `medium` finding is produced and names version 5.3.0

#### Scenario: Status denied
- **WHEN** `/idp/status` returns the IdP error page or a non-200 status
- **THEN** no REMOTE-HTTP-001 finding is produced

### Requirement: Version banners
A `Server` header containing a digit, any `X-Powered-By` header, or an error page body containing `Apache Tomcat/` or `Jetty://` followed by a version SHALL produce one `low` finding (REMOTE-HTTP-003) listing what was seen.

#### Scenario: Tomcat error page
- **WHEN** `/idp/shibbocheck-not-found` returns a page containing `Apache Tomcat/10.1.34`
- **THEN** a `low` finding lists `Apache Tomcat/10.1.34`

#### Scenario: Server without version
- **WHEN** the only banner is `Server: Apache`
- **THEN** no REMOTE-HTTP-003 finding is produced

### Requirement: Stack traces
A response body containing a Java stack frame (`at <package>.<Class>.<method>(`) or a `java.lang.*Exception` name SHALL produce a `medium` finding (REMOTE-HTTP-004) naming the path.

#### Scenario: Stack trace on SSO error
- **WHEN** the invalid SSO request returns a page with `at org.opensaml.`
- **THEN** a `medium` finding names `/idp/profile/SAML2/Redirect/SSO`

### Requirement: HSTS
If no response carries a `Strict-Transport-Security` header with `max-age` greater than 0, the check SHALL produce a `low` finding (REMOTE-HTTP-005).

#### Scenario: No HSTS
- **WHEN** no response has `Strict-Transport-Security`
- **THEN** a `low` finding is produced

### Requirement: Session cookies
Cookies named `JSESSIONID` (with or without prefix) or containing `shib_idp_session` SHALL count as session cookies. A session cookie without `Secure` SHALL produce a `medium` finding (REMOTE-HTTP-006), without `HttpOnly` a `low` finding (REMOTE-HTTP-007), and without `SameSite` an `info` finding (REMOTE-HTTP-008), each once per cookie name. If no session cookie is seen, the check SHALL produce an `info` finding (REMOTE-HTTP-009) that cookies were not checked.

#### Scenario: Insecure JSESSIONID
- **WHEN** a response sets `JSESSIONID=abc; Path=/idp; HttpOnly`
- **THEN** a `medium` finding (no `Secure`) and an `info` finding (no `SameSite`) name `JSESSIONID`

#### Scenario: No cookies
- **WHEN** no response sets a session cookie
- **THEN** an `info` finding states that session cookies were not checked

### Requirement: Front-end web server
A `Server` header naming Apache, nginx, Microsoft-IIS, LiteSpeed or Caddy, or any `Via` header, SHALL produce an `info` finding (REMOTE-HTTP-010) that a front-end web server is in place and that TLS and header findings belong to its configuration.

#### Scenario: Apache in front
- **WHEN** responses carry `Server: Apache`
- **THEN** an `info` finding names Apache
