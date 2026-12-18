## MODIFIED Requirements

### Requirement: Connection settings
The check SHALL evaluate the keys `ldapURL`, `useStartTLS`, `sslConfig` and `trustCertificates` for authentication (`idp.authn.LDAP.*`) and attribute resolution (`idp.attribute.resolver.LDAP.*`). An unset resolver key SHALL take the authentication value. `%{name}` and `%{name:default}` placeholders SHALL be expanded. Defaults SHALL be `useStartTLS = true` and `sslConfig = certificateTrust`. A connection without an LDAP URL SHALL NOT be evaluated.

#### Scenario: No LDAP configured
- **WHEN** neither `idp.authn.LDAP.ldapURL` nor `idp.attribute.resolver.LDAP.ldapURL` is set
- **THEN** no finding is produced

#### Scenario: Shipped IdP 5.3.0 ldap.properties
- **WHEN** `conf/ldap.properties` is the unchanged IdP 5.3.0 file (`ldap://localhost:10389`, resolver keys `%{idp.authn.LDAP.useStartTLS:true}` and `%{idp.authn.LDAP.trustCertificates:undefined}`) and `credentials/ldap-server.crt` does not exist
- **THEN** no finding is produced

### Requirement: Trust anchors
For a connection that uses TLS and has at least one non-loopback host, `sslConfig = jvmTrust` SHALL produce a `medium` finding (LOCAL-LDAP-002). `sslConfig = certificateTrust` with an empty, unset or `undefined` `trustCertificates`, or with a path that does not exist, SHALL produce a `medium` finding (LOCAL-LDAP-003). Relative paths and `%{idp.home}` SHALL be resolved against the IdP home. `keyStoreTrust` SHALL produce no trust anchor finding.

#### Scenario: JVM trust
- **WHEN** `sslConfig = jvmTrust`
- **THEN** a `medium` finding is produced

#### Scenario: Trust anchor missing
- **WHEN** `sslConfig` is not set and `trustCertificates` is not set
- **THEN** a `medium` finding is produced

#### Scenario: Trust anchor file not found
- **WHEN** `trustCertificates = %{idp.home}/credentials/ldap-server.crt` and that file does not exist
- **THEN** a `medium` finding names the resolved path

#### Scenario: Loopback directory with StartTLS
- **WHEN** `ldapURL = ldap://localhost:10389`, StartTLS is on and the trust anchor file does not exist
- **THEN** no finding is produced
