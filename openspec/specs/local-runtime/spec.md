# local-runtime Specification

## Purpose

Checks that the Java runtime and servlet container (Tomcat or Jetty) the IdP runs on are still supported and match the IdP's requirements, so the IdP does not run on software without security fixes.

## Requirements

### Requirement: Java detection
The check SHALL use the Java home from `--java-home` if given. Otherwise it SHALL try, in order: the `JAVA_HOME` environment variable, the target of `/etc/alternatives/java` (two directories up from `bin/java`), and `/usr/lib/jvm/default-java`. The first directory with a `release` file SHALL be used, and its `JAVA_VERSION` SHALL give the version. If no Java is found, the check SHALL produce an `info` finding (LOCAL-RT-007) that Java was not checked.

#### Scenario: Debian OpenJDK
- **WHEN** `/etc/alternatives/java` points to `/usr/lib/jvm/java-17-openjdk-amd64/bin/java` and that JDK's `release` contains `JAVA_VERSION="17.0.13"`
- **THEN** Java 17 is evaluated and no Java finding is produced

#### Scenario: Not found
- **WHEN** no flag is given and none of the locations has a `release` file
- **THEN** an `info` finding states that Java was not checked and names `--java-home`

### Requirement: Java version rules
A Java major version below 17 SHALL produce a `high` finding (LOCAL-RT-001). A major version of 17 or higher that is not an LTS release (LTS: 17, 21, 25 and every fourth release after) SHALL produce a `medium` finding (LOCAL-RT-002). An LTS release SHALL produce no finding.

#### Scenario: Old Java
- **WHEN** `JAVA_VERSION="11.0.20"`
- **THEN** a `high` finding is produced

#### Scenario: Non-LTS Java
- **WHEN** `JAVA_VERSION="24.0.1"`
- **THEN** a `medium` finding is produced

#### Scenario: LTS Java
- **WHEN** `JAVA_VERSION="21.0.5"`
- **THEN** no Java finding is produced

### Requirement: Container detection
The check SHALL use the container home from `--container-home` if given. Otherwise it SHALL try `CATALINA_HOME`, `JETTY_HOME`, `/usr/share/tomcat11`, `/usr/share/tomcat10`, `/usr/share/jetty12`, and directories matching `/opt/tomcat*` and `/opt/jetty*`. If no container is found, the check SHALL produce an `info` finding (LOCAL-RT-007) that the container was not checked.

#### Scenario: No container
- **WHEN** no flag is given and none of the locations holds Tomcat or Jetty
- **THEN** an `info` finding states that the container was not checked and names `--container-home`

### Requirement: Container version
A directory with `lib/catalina.jar` SHALL be Tomcat, versioned by `server.number` in the jar's `org/apache/catalina/util/ServerInfo.properties`. A directory with `lib/jetty-server-<version>.jar` SHALL be Jetty, versioned by the file name.

#### Scenario: Debian Tomcat 10
- **WHEN** `/usr/share/tomcat10/lib/catalina.jar` holds `server.number=10.1.34.0`
- **THEN** Tomcat 10.1.34 is evaluated

#### Scenario: Jetty home
- **WHEN** `--container-home /opt/jetty-home` and `/opt/jetty-home/lib/jetty-server-12.1.5.jar` exists
- **THEN** Jetty 12.1.5 is evaluated

### Requirement: Container end of life
The container's release cycle SHALL be looked up in the release data (Tomcat: `major.minor`; Jetty: `major.minor`, else `major`). A cycle whose end-of-life date is on or before today SHALL produce a `high` finding (LOCAL-RT-003). A cycle not in the data SHALL produce an `info` finding (LOCAL-RT-007) that it was not evaluated.

#### Scenario: Tomcat 9 after its EOL
- **WHEN** Tomcat 9.0.x is found and the data says cycle `9.0` ends on 2027-03-31 and today is 2027-04-01
- **THEN** a `high` finding is produced

#### Scenario: Jetty 11
- **WHEN** Jetty 11.0.26 is found and cycle `11` ended on 2025-01-01
- **THEN** a `high` finding is produced

### Requirement: Servlet compatibility
With the installed IdP version from `dist/idp.installed.version`, an IdP 5.2.0 or later on Tomcat below 11 or Jetty below 12.1, or an IdP below 5.2.0 on Tomcat 11 or later, SHALL produce a `medium` finding (LOCAL-RT-004) naming the required container.

#### Scenario: DFN Tomcat after IdP upgrade
- **WHEN** IdP 5.3.0 runs on Tomcat 10.1.34
- **THEN** a `medium` finding states that IdP 5.2+ requires Servlet 6.1 (Tomcat 11+ or Jetty 12.1+)

#### Scenario: Supported combination
- **WHEN** IdP 5.3.0 runs on Jetty 12.1.5
- **THEN** no LOCAL-RT-004 finding is produced

### Requirement: Container patch level
If the container version is lower than the latest version of its cycle in the release data, the check SHALL produce a `low` finding (LOCAL-RT-005) naming both versions.

#### Scenario: Outdated Tomcat
- **WHEN** Tomcat 10.1.34 is found and the data lists `10.1.63` as latest for cycle `10.1`
- **THEN** a `low` finding names 10.1.34 and 10.1.63

### Requirement: Packaged container
A container found under `/usr/share/` SHALL produce an `info` finding (LOCAL-RT-006) that Shibboleth does not officially support OS-packaged containers and that the package may backport fixes without changing the version.

#### Scenario: Debian package
- **WHEN** the container is `/usr/share/tomcat10`
- **THEN** an `info` finding is produced
