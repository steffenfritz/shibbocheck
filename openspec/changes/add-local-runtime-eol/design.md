# Design

## Context

See proposal.md for motivation and the specs for the rules. Sources, verified 2026-12-18:

- Shibboleth IdP5 SystemRequirements (https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199511079): Java 17 is the minimum; IdP 5.2.0+ requires Servlet API 6.1 ("Jetty 12.1+, Tomcat 11+"); 5.0.x–5.1.x require Servlet 5.0 ("Tomcat 10.1 (apparently NOT Tomcat 11)"); Jetty 12.1 recommended; "We also do not officially support any 'packaged' containers provided by OS vendors."
- DFN de:shibidp:prepare-java and prepare-tomcat: Debian 12 `openjdk-17-jdk` and `tomcat10`; no rule on updates or EOL.
- endoflife.date legacy API `https://endoflife.date/api/<product>.json`: a JSON array of cycles with `cycle`, `eol` (`false` or `YYYY-MM-DD`), `latest`, `latestReleaseDate`. Products `tomcat` (cycles `11.0`, `10.1`, `9.0`, …) and `eclipse-jetty` (cycles `12.1`, `12.0`, `11`, `10`, …).

## Goals / Non-Goals

**Goals:**
- Report end-of-life or unsupported Java and container versions from files only.

**Non-Goals:**
- Vendor-specific Java EOL dates (decided: LTS rule only) and a supported-vendor check.
- Auto-detection on Windows; the flags work there.
- Detecting which Java the container actually starts with (e.g. `JAVA_HOME` in `/etc/default/tomcat10`).
- Containers other than Tomcat and Jetty.

## Decisions

### Release data
`Raw` gains `Tomcat, Jetty []byte`; `Data` gains `EOL map[string][]Cycle` keyed by `"tomcat"` and `"jetty"`, with `Cycle{Name, EOL, Latest string}` (`EOL` empty when `false`). `eol` is decoded via `json.RawMessage` (bool or string). Parse rejects an empty array. `Download` fetches the two JSON files from `EOLBaseURL = "https://endoflife.date/api/"` with the same client, HTTPS-only redirect rule and 1 MiB limit (the existing `get` gets a base URL argument). A failure of any file fails the whole update, so data is never mixed. `Regenerate` writes `tomcat.json` and `eclipse-jetty.json`; the workflow's "drop date-only changes" step and `add-paths` cover them.

### Target
`checks.Target` gains `JavaHome, ContainerHome string`. Empty means search.

### Detection
`findJava(flag)`: candidates as in the spec; `/etc/alternatives/java` is resolved with `filepath.EvalSymlinks`, then `../..`. `release` is parsed with `idp.ParseProperties` and quotes trimmed. Major version: first number of `JAVA_VERSION`, with `1.8` mapped to 8.

`findContainer(flag)`: candidates in spec order, `/opt/tomcat*` and `/opt/jetty*` via `filepath.Glob` (sorted, first match). Tomcat: `archive/zip` open `lib/catalina.jar`, read `org/apache/catalina/util/ServerInfo.properties`, take `server.number` and drop a fourth component. Jetty: `filepath.Glob(lib/jetty-server-*.jar)`, version from the name. Detection runs only on non-Windows (`runtime.GOOS`) unless a flag is given.

Shortcut: first matching location wins even if several exist; the target names the path, so the user can override with the flag.

### Rules
- LTS: `major == 17 || major > 17 && (major-17)%4 == 0`.
- Cycle lookup: `major.minor`, then `major`. Tomcat cycles are `11.0`, `10.1`, so `major.minor` matches.
- EOL: `Cycle.EOL != "" && EOL <= today` (string compare on ISO dates; today injected for tests via a package variable `now`).
- Servlet: IdP version from the existing `installedIdPVersion`; skipped if unknown.
- Patch: `releasedata.Compare` on parsed versions.
- Packaged: container path starts with `/usr/share/`.

### Rule IDs
| ID | Severity | Rule |
|----|----------|------|
| LOCAL-RT-001 | high | Java major < 17 |
| LOCAL-RT-002 | medium | Java non-LTS |
| LOCAL-RT-003 | high | container cycle end of life |
| LOCAL-RT-004 | medium | container does not match IdP's Servlet requirement |
| LOCAL-RT-005 | low | container older than latest patch of its cycle |
| LOCAL-RT-006 | info | OS-packaged container |
| LOCAL-RT-007 | info | Java/container not found or cycle not in data |

References: SystemRequirements for 001, 002, 004, 006; endoflife.date product page for 003 and 005.

## Risks / Trade-offs

- [Debian backports fixes without changing the upstream version → LOCAL-RT-005 false positive] → Accepted; LOCAL-RT-006 explains it next to it.
- [The detected Java is not the one the container uses] → Target names the path; `--java-home` overrides.
- [endoflife.date has no stated license/terms on its pages] → Only cycle dates and version numbers are embedded; source and date are printed. Check the repository license before release.
- [`--update` now depends on a second host] → Same fallback as today.
