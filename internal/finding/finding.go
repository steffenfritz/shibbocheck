// Package finding defines the result format shared by all checks and its
// text and TSV representations.
package finding

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// Severity is ordered: a higher value is more severe.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// Finding is one result of a check. Mode is "local" or "remote".
type Finding struct {
	CheckID   string
	Mode      string
	Severity  Severity
	Target    string
	Title     string
	Detail    string
	Reference string
}

// ExitCode returns 1 if any finding is Low or higher, else 0.
// Tool errors (exit code 2) are decided by the caller.
func ExitCode(fs []Finding) int {
	for _, f := range fs {
		if f.Severity >= Low {
			return 1
		}
	}
	return 0
}

// WriteText prints findings sorted by severity (highest first) and a summary.
// checksRun is the number of checks executed, so an empty run is not mistaken
// for a passed audit.
func WriteText(w io.Writer, fs []Finding, checksRun int) error {
	if checksRun == 0 {
		_, err := fmt.Fprintln(w, "No checks were run (none registered for this mode).")
		return err
	}
	if len(fs) == 0 {
		_, err := fmt.Fprintf(w, "No findings (%d checks run).\n", checksRun)
		return err
	}
	sorted := append([]Finding(nil), fs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Severity > sorted[j].Severity })

	var b strings.Builder
	var counts [Critical + 1]int
	for _, f := range sorted {
		if f.Severity >= Info && f.Severity <= Critical {
			counts[f.Severity]++
		}
		fmt.Fprintf(&b, "[%s] %s  %s\n  %s\n", strings.ToUpper(f.Severity.String()), f.CheckID, f.Target, f.Title)
		if f.Detail != "" {
			fmt.Fprintf(&b, "  %s\n", f.Detail)
		}
		if f.Reference != "" {
			fmt.Fprintf(&b, "  %s\n", f.Reference)
		}
		b.WriteString("\n")
	}
	parts := make([]string, 0, len(counts))
	for s := Critical; s >= Info; s-- {
		parts = append(parts, fmt.Sprintf("%s: %d", s, counts[s]))
	}
	fmt.Fprintf(&b, "Summary (%d checks run): %s\n", checksRun, strings.Join(parts, ", "))
	_, err := io.WriteString(w, b.String())
	return err
}

// TSVHeader is the fixed column order of the TSV export.
var TSVHeader = []string{"check_id", "mode", "severity", "target", "title", "detail", "reference"}

var tsvEscaper = strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\r", `\r`, "\n", `\n`)

// WriteTSV writes a header row and one escaped row per finding.
func WriteTSV(w io.Writer, fs []Finding) error {
	var b strings.Builder
	b.WriteString(strings.Join(TSVHeader, "\t") + "\n")
	for _, f := range fs {
		row := []string{f.CheckID, f.Mode, f.Severity.String(), f.Target, f.Title, f.Detail, f.Reference}
		for i, v := range row {
			row[i] = tsvEscaper.Replace(v)
		}
		b.WriteString(strings.Join(row, "\t") + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
