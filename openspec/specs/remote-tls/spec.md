# remote-tls Specification

## Purpose

Checks the TLS setup the IdP (or its front-end web server) presents: the server certificate chain against the DFN rules, and protocol versions and cipher suites against BSI TR-03116-4, reporting features Go cannot test as untested rather than passed.

## Requirements

### Requirement: Server certificate
The check SHALL connect to the host and port of `--url` and validate the presented chain against the system trust store and the host name. An expired certificate, an untrusted chain or a host name mismatch SHALL produce a `high` finding (REMOTE-TLS-001). A valid certificate expiring in less than 30 days SHALL produce a `medium` finding (REMOTE-TLS-002).

#### Scenario: Expired certificate
- **WHEN** the leaf certificate expired yesterday
- **THEN** a `high` finding states the expiry date

#### Scenario: Expiring soon
- **WHEN** the valid leaf certificate expires in 10 days
- **THEN** a `medium` finding is produced

#### Scenario: Wrong host name
- **WHEN** the certificate is valid for `other.example.org` only
- **THEN** a `high` finding names the host name mismatch

### Requirement: Certificate chain
If validation fails because the issuer is unknown and the last certificate sent is not self-signed, the finding SHALL say that an intermediate certificate is probably missing (REMOTE-TLS-003, `high`) instead of REMOTE-TLS-001. If validation succeeds and the server sends certificates that are not part of the verified chain, or sends a self-signed root, the check SHALL produce a `low` finding (REMOTE-TLS-004), because DFN expects only the server certificate and its intermediates.

#### Scenario: Missing intermediate
- **WHEN** the server sends only a leaf issued by an intermediate CA, and only the root is trusted
- **THEN** a `high` finding says the chain is incomplete

#### Scenario: Root sent
- **WHEN** the server sends leaf, intermediate and the self-signed root
- **THEN** a `low` finding names the extra root certificate

### Requirement: Protocol versions
The check SHALL try TLS 1.0, 1.1 and 1.3 separately. An accepted TLS 1.0 or 1.1 handshake SHALL produce a `high` finding (REMOTE-TLS-005) per version. A refused TLS 1.3 handshake SHALL produce an `info` finding (REMOTE-TLS-006).

#### Scenario: TLS 1.0 accepted
- **WHEN** the server accepts a TLS 1.0 handshake
- **THEN** a `high` finding names TLS 1.0

#### Scenario: Modern server
- **WHEN** the server accepts only TLS 1.2 and 1.3
- **THEN** no protocol finding is produced

### Requirement: Required TLS 1.2 suite
The check SHALL offer only `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` in a TLS 1.2 handshake. If the server refuses, the check SHALL produce a `low` finding (REMOTE-TLS-007).

#### Scenario: Suite missing
- **WHEN** the server's TLS 1.2 configuration offers only AES-256-GCM suites
- **THEN** a `low` finding is produced

### Requirement: Weak cipher suites
The check SHALL offer, each in its own TLS 1.2 handshake, only static RSA key exchange suites, only AES-CBC suites, only RC4 suites, and only 3DES suites. An accepted handshake SHALL produce, naming the negotiated suite: static RSA `info` (REMOTE-TLS-008), AES-CBC `info` (REMOTE-TLS-009), RC4 `high` (REMOTE-TLS-010), 3DES `medium` (REMOTE-TLS-011).

#### Scenario: CBC accepted
- **WHEN** the server accepts `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`
- **THEN** an `info` finding names that suite

#### Scenario: 3DES accepted
- **WHEN** the server accepts `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA`
- **THEN** a `medium` finding names that suite

### Requirement: Untestable features
Every run SHALL produce one `info` finding (REMOTE-TLS-012) stating that SSLv3, DHE suites, individual TLS 1.3 suites, CCM and CBC-SHA384 suites were not tested, because Go's TLS client cannot offer them. These features SHALL never be reported as passed.

#### Scenario: Always listed
- **WHEN** a remote run completes the TLS check
- **THEN** exactly one REMOTE-TLS-012 finding lists the untested features

### Requirement: Connection failure
If no TLS connection at all can be established (no handshake succeeds, including the certificate probe), the check SHALL return an error naming the host, so the run exits with code 2.

#### Scenario: Port closed
- **WHEN** nothing listens on the host and port
- **THEN** stderr names the host and the exit code is 2
