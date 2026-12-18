## MODIFIED Requirements

### Requirement: Requested paths
The check SHALL request `/idp/`, `/idp/status`, `/idp/profile/admin/metrics`, the invalid SSO request `/idp/profile/SAML2/Redirect/SSO?SAMLRequest=shibbocheck` and `/idp/shibbocheck-not-found`, and evaluate all responses. An admin endpoint (`/idp/status`, `/idp/profile/admin/metrics`) not reachable on the plain request SHALL be requested once more with spoofed forwarded headers. All requests are credential-free `GET`s; `resolvertest` is never requested.

#### Scenario: Requests per run
- **WHEN** both admin endpoints are reachable on the plain request
- **THEN** only the five base paths are requested and no spoofed request is sent

#### Scenario: Spoofed retry when denied
- **WHEN** the plain `/idp/status` response is not reachable
- **THEN** `/idp/status` is requested once more with `X-Forwarded-For: 127.0.0.1` and `Forwarded: for="127.0.0.1"`

## ADDED Requirements

### Requirement: Forwarded-header access control bypass
If an admin endpoint (`/idp/status`, `/idp/profile/admin/metrics`) is not reachable on the plain request but reachable on the repeat request with `X-Forwarded-For: 127.0.0.1` and `Forwarded: for="127.0.0.1"` (same success marker as REMOTE-HTTP-001/002), the check SHALL produce a `high` finding REMOTE-HTTP-011 for that endpoint, saying the IP access control trusts a client-supplied forwarded header.

#### Scenario: Bypass detected
- **WHEN** `/idp/status` returns the IdP error page on the plain request but returns `200` with `idp_version:` when `X-Forwarded-For: 127.0.0.1` is set
- **THEN** a `high` finding (REMOTE-HTTP-011) names `/idp/status`, says the front end must discard incoming `Forwarded`/`X-Forwarded-*` headers, and notes that `resolvertest` and other IP-restricted admin flows are exposed the same way

#### Scenario: No bypass when header ignored
- **WHEN** `/idp/status` is not reachable on both the plain and the spoofed request
- **THEN** no REMOTE-HTTP-011 finding is produced
