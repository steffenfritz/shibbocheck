# findings-report Specification

## Purpose

Defines the single finding format all checks produce and how findings are reported on stdout and exported as TSV, so results stay comparable across runs and tools.

## Requirements

### Requirement: Finding fields
Every finding SHALL carry the fields `check_id`, `mode`, `severity`, `target`, `title`, `detail` and `reference`. `mode` is `local` or `remote`. `severity` is one of `info`, `low`, `medium`, `high`, `critical`.

#### Scenario: Complete finding
- **WHEN** a check reports a problem
- **THEN** the finding has a non-empty `check_id`, `mode`, `severity`, `target` and `title`

### Requirement: Stdout report
The tool SHALL print findings to stdout ordered by severity, highest first, followed by a summary line with the count per severity. A run with no findings SHALL say so.

#### Scenario: Findings present
- **WHEN** a run produces one `high` and two `info` findings
- **THEN** the `high` finding is printed first and the summary shows `high: 1` and `info: 2`

#### Scenario: No findings
- **WHEN** a run produces no findings
- **THEN** the report states that no findings were produced

#### Scenario: No checks registered
- **WHEN** the selected mode has no registered checks
- **THEN** the report states that no checks were run, so the run cannot be mistaken for a passed audit

### Requirement: TSV export
When `--tsv <file>` is given, the tool SHALL write a UTF-8 TSV file with a header row and one finding per row, in the column order `check_id, mode, severity, target, title, detail, reference`. An existing file SHALL be overwritten.

#### Scenario: Export with findings
- **WHEN** the user passes `--tsv out.tsv` and the run produces two findings
- **THEN** `out.tsv` contains the header row and exactly two data rows

#### Scenario: Export without findings
- **WHEN** the user passes `--tsv out.tsv` and the run produces no findings
- **THEN** `out.tsv` contains only the header row

### Requirement: TSV escaping
Tabs, carriage returns, newlines and backslashes inside field values SHALL be escaped as `\t`, `\r`, `\n` and `\\`, so that each finding stays on exactly one line.

#### Scenario: Multi-line detail
- **WHEN** a finding's `detail` contains a newline and a tab
- **THEN** the TSV row contains `\n` and `\t` literally and the row count is unchanged

### Requirement: Check errors are not passes
If a check cannot run (for example, a file is unreadable or the host is unreachable), the tool SHALL continue with the remaining checks, print the error with the check ID to stderr, and exit with code 2.

#### Scenario: One check fails
- **WHEN** one of several checks returns an error
- **THEN** the other checks still run, their findings are reported, the error appears on stderr, and the exit code is 2
