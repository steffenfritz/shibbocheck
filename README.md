# shibbocheck

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/steffenfritz/shibbocheck/badge)](https://scorecard.dev/viewer/?uri=github.com/steffenfritz/shibbocheck)

shibbocheck tests your Shibboleth IdP for configuration errors and vulnerabilities, measured against the DFN-AAI setup.

> Status: early development. The command line frame works, but no checks are implemented yet.

## Build

```
go build ./cmd/shibbocheck
```

Standard library only. Builds for Linux, FreeBSD and Windows.

## Usage

```
shibbocheck local  --idp-home /opt/shibboleth-idp [--tsv out.tsv]
shibbocheck remote --url https://idp.example.org  [--tsv out.tsv]
```

- `local` checks the IdP installation on this machine.
- `remote` checks the IdP over the network. Only `https` URLs are accepted.
- `--tsv <file>` also writes all findings to a TSV file. An existing file is overwritten.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No findings above `info` |
| 1 | At least one finding `low`, `medium`, `high` or `critical` |
| 2 | Tool error: bad arguments, a check could not run, or the TSV file could not be written |

## TSV format

Header row, then one finding per row, tab-separated, in this column order:

```
check_id  mode  severity  target  title  detail  reference
```

- `mode`: `local` or `remote`
- `severity`: `info`, `low`, `medium`, `high`, `critical`
- Tabs, newlines, carriage returns and backslashes inside values are written as `\t`, `\n`, `\r` and `\\`, so every finding stays on one line.
