# local-ldap-tls Specification

## Purpose

Checks that the IdP's LDAP/AD connections for authentication and attribute resolution use TLS and validate the directory server's certificate, so bind and user passwords cannot be read or intercepted on the network.

## Requirements

### Requirement: Connection settings
The check SHALL evaluate the keys `ldapURL`, `useStartTLS`, `sslConfig` and `trustCertificates` for authentication (`idp.authn.LDAP.*`) and attribute resolution (`idp.attribute.resolver.LDAP.*`). An unset resolver key SHALL take the authentication value. `%{name}` and `%{name:default}` placeholders SHALL be expanded. Defaults SHALL be `useStartTLS = true` and `sslConfig = certificateTrust`. A connection without an LDAP URL SHALL NOT be evaluated.

#### Scenario: No LDAP configured
- **WHEN** neither `idp.authn.LDAP.ldapURL` nor `idp.attribute.resolver.LDAP.ldapURL` is set
- **THEN** no finding is produced

#### Scenario: Shipped IdP 5.3.0 ldap.properties
- **WHEN** `conf/ldap.properties` is the unchanged IdP 5.3.0 file (`ldap://localhost:10389`, resolver keys `%{idp.authn.LDAP.useStartTLS:true}` and `%{idp.authn.LDAP.trustCertificates:undefined}`) and `credentials/ldap-server.crt` does not exist
- **THEN** no finding is produced

### Requirement: Identical connections reported once
If both connections have identical effective settings, findings SHALL be reported once, for authentication only.

#### Scenario: Resolver inherits authentication settings
- **WHEN** `idp.attribute.resolver.LDAP.ldapURL = %{idp.authn.LDAP.ldapURL}` and no other resolver key is set
- **THEN** each problem is reported once, for authentication

#### Scenario: Resolver split off
- **WHEN** authentication uses `ldaps://` with a valid trust anchor and `idp.attribute.resolver.LDAP.ldapURL = ldap://ldap.example.org` with `idp.attribute.resolver.LDAP.useStartTLS = false`
- **THEN** one `high` finding is produced for the attribute resolution connection

### Requirement: TLS required
A connection SHALL produce a `high` finding (LOCAL-LDAP-001) if its `sslConfig` is `disabled`, or its URL uses the `ldap://` scheme and `useStartTLS` is `false`. If every host in the URL is `localhost` or a loopback address, the finding SHALL be `info` instead. The bind password SHALL NOT appear in any finding.

#### Scenario: DFN example
- **WHEN** `ldapURL = ldaps://ldap.example.org:636`, `useStartTLS = false`, `sslConfig = certificateTrust` and `trustCertificates` points to an existing file
- **THEN** no finding is produced

#### Scenario: Plain LDAP
- **WHEN** `ldapURL = ldap://ldap.example.org` and `useStartTLS = false`
- **THEN** a `high` finding is produced

#### Scenario: StartTLS
- **WHEN** `ldapURL = ldap://ldap.example.org` and `useStartTLS` is not set
- **THEN** LOCAL-LDAP-001 is not produced

#### Scenario: TLS disabled
- **WHEN** `ldapURL = ldaps://ldap.example.org` and `sslConfig = disabled`
- **THEN** a `high` finding is produced

#### Scenario: Loopback directory
- **WHEN** `ldapURL = ldap://localhost:10389` and `useStartTLS = false`
- **THEN** an `info` finding is produced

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

### Requirement: Host name verification
Each data connector element in `conf/attribute-resolver*.xml` with `disableHostnameVerification="true"` SHALL produce a `high` finding (LOCAL-LDAP-004) naming the file and the connector `id`. A missing file SHALL produce no finding.

#### Scenario: Host name check disabled
- **WHEN** `conf/attribute-resolver.xml` contains `<DataConnector id="myLDAP" xsi:type="LDAPDirectory" disableHostnameVerification="true">`
- **THEN** a `high` finding names `conf/attribute-resolver.xml` and `myLDAP`
