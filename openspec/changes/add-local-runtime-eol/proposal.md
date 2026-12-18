# Proposal

## Why

The IdP is only as secure as the Java runtime and servlet container it runs in. An end-of-life Tomcat or Jetty no longer gets security fixes, a non-LTS Java gets updates for only six months, and since IdP 5.2.0 Shibboleth requires Servlet 6.1 (Jetty 12.1+ or Tomcat 11+). DFN's installation guide still uses Debian's `tomcat10` (10.1), so IdPs upgraded to 5.2+ by that guide run on a container Shibboleth no longer supports. This is local check 9 from CLAUDE.md.

## What Changes

- New local check `LOCAL-RT` that finds the Java runtime and the servlet container (Tomcat or Jetty) and reads their versions from files (no shell-outs):
  - Java major below 17: `high`
  - Java non-LTS release: `medium`
  - container release cycle past its end-of-life date: `high`
  - IdP 5.2.0+ on Tomcat < 11 or Jetty < 12.1, or IdP < 5.2 on Tomcat 11+: `medium`
  - container older than the newest patch release of its cycle: `low`
  - container installed from an OS package: `info`
  - Java or container not found, or its cycle not in the data: `info` (not checked)
- New optional flags `--java-home` and `--container-home` for `shibbocheck local`; without them the tool looks in well-known locations.
- The release data gains endoflife.date's Tomcat and Jetty data, embedded, refreshed by `--update`, `go generate` and the weekly workflow.

Out of scope: vendor-specific Java end-of-life dates (an LTS Java gives no finding), a supported-vendor check of the Java runtime, and auto-detection of Windows installations (the flags work there).

## Capabilities

### New Capabilities
- `local-runtime`: rules for the Java runtime and servlet container the IdP runs on.

### Modified Capabilities
- `cli`: local mode accepts `--java-home` and `--container-home`.
- `release-data`: the embedded and downloaded data include endoflife.date data for Tomcat and Jetty.

## Impact

- New code in `internal/checks/` (detection and rules) and `internal/releasedata/` (two more files, `Data` gains EOL cycles).
- `cmd/shibbocheck`: two flags passed through `checks.Target`.
- `--update` now also contacts `https://endoflife.date`; a failure there falls back to the embedded snapshot like today.
- Still standard library only (`archive/zip`, `encoding/json`).
