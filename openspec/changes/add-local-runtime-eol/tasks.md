# Tasks

## 1. Release data

- [x] 1.1 Add endoflife.date `tomcat.json` and `eclipse-jetty.json` to `Raw`, `Parse` (`Cycle{Name, EOL, Latest}`, `eol` bool or date), `Download`, `Fetch`, `Regenerate` and the embedded snapshot; verify with tests for parsing (`eol: false` and a date), an empty array (error), an HTTP 500 from the EOL server (whole update fails) and the embedded snapshot parsing
- [x] 1.2 Run `go generate ./internal/releasedata` to add the two files; update the `release-data` workflow (date-only check and `add-paths`) and its PR text

## 2. Detection

- [x] 2.1 Add `JavaHome`/`ContainerHome` to `checks.Target` and `--java-home`/`--container-home` to `local` (must be existing directories); verify with `run()` tests for a missing path (exit 2) and usage text
- [x] 2.2 Implement Java detection (flag, `JAVA_HOME`, `/etc/alternatives/java`, `/usr/lib/jvm/default-java`; `release` parsing, `1.8` → 8); verify with fixture JDK dirs and a symlink test (Unix only)
- [x] 2.3 Implement container detection (flag, env, fixed and globbed paths; Tomcat via `catalina.jar`, Jetty via `jetty-server-*.jar`); verify with a generated `catalina.jar` fixture (10.1.34.0) and a Jetty 12.1.5 jar name

## 3. Rules (LOCAL-RT)

- [x] 3.1 Implement LOCAL-RT-001/002 and 007 for Java; verify with 11.0.20 (high), 24.0.1 (medium), 21.0.5 (none) and not found (info)
- [x] 3.2 Implement LOCAL-RT-003/005/007 with injected `now`; verify with Tomcat 9 after its EOL (high), Jetty 11 (high), Tomcat 10.1.34 vs latest 10.1.63 (low), latest version (none), unknown cycle (info)
- [x] 3.3 Implement LOCAL-RT-004 and 006; verify with IdP 5.3.0 + Tomcat 10.1 (medium), IdP 5.3.0 + Jetty 12.1 (none), IdP 5.1.0 + Tomcat 11 (medium), `/usr/share/tomcat10` (info)

## 4. Wiring and docs

- [x] 4.1 Register `LOCAL-RT` in `checks.Local`; update README (flags, rules, endoflife.date as data source) and CLAUDE.md Sources; verify with a `run()` test using `--java-home`/`--container-home` fixtures that gives LOCAL-RT-004 in the TSV

## 5. Integration

- [x] 5.1 Run `go vet ./...`, `go test ./...` and cross-builds for linux, freebsd and windows; all pass

## Workflow follow-up

- After merge, archive the change with `openspec archive add-local-runtime-eol`.
