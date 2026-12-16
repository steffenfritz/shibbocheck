package finding

import (
	"strings"
	"testing"
)

func TestSeverityOrderAndNames(t *testing.T) {
	order := []Severity{Info, Low, Medium, High, Critical}
	names := []string{"info", "low", "medium", "high", "critical"}
	for i, s := range order {
		if s.String() != names[i] {
			t.Errorf("%d: got %q, want %q", i, s, names[i])
		}
		if i > 0 && order[i-1] >= s {
			t.Errorf("%s must be less than %s", order[i-1], s)
		}
	}
}

func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		sev  []Severity
		want int
	}{
		{nil, 0},
		{[]Severity{Info, Info}, 0},
		{[]Severity{Info, Low}, 1},
		{[]Severity{Medium}, 1},
		{[]Severity{High}, 1},
		{[]Severity{Critical}, 1},
	} {
		var fs []Finding
		for _, s := range tc.sev {
			fs = append(fs, Finding{Severity: s})
		}
		if got := ExitCode(fs); got != tc.want {
			t.Errorf("%v: got %d, want %d", tc.sev, got, tc.want)
		}
	}
}

func TestWriteTextOrderAndSummary(t *testing.T) {
	fs := []Finding{
		{CheckID: "A", Severity: Info, Title: "first info"},
		{CheckID: "B", Severity: High, Title: "the high one"},
		{CheckID: "C", Severity: Info, Title: "second info"},
	}
	var b strings.Builder
	if err := WriteText(&b, fs, 3); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	h, i1, i2 := strings.Index(out, "[HIGH] B"), strings.Index(out, "[INFO] A"), strings.Index(out, "[INFO] C")
	if h < 0 || i1 < 0 || i2 < 0 || !(h < i1 && i1 < i2) {
		t.Errorf("wrong order:\n%s", out)
	}
	if !strings.Contains(out, "high: 1") || !strings.Contains(out, "info: 2") {
		t.Errorf("summary missing counts:\n%s", out)
	}
}

func TestWriteTextNoFindings(t *testing.T) {
	var b strings.Builder
	WriteText(&b, nil, 2)
	if !strings.Contains(b.String(), "No findings") {
		t.Errorf("got %q", b.String())
	}
}

func TestWriteTextNoChecks(t *testing.T) {
	var b strings.Builder
	WriteText(&b, nil, 0)
	if !strings.Contains(b.String(), "No checks were run") {
		t.Errorf("got %q", b.String())
	}
}

func TestWriteTSV(t *testing.T) {
	header := strings.Join(TSVHeader, "\t")
	if header != "check_id\tmode\tseverity\ttarget\ttitle\tdetail\treference" {
		t.Fatalf("header changed: %q", header)
	}

	var empty strings.Builder
	WriteTSV(&empty, nil)
	if empty.String() != header+"\n" {
		t.Errorf("empty export: got %q", empty.String())
	}

	fs := []Finding{
		{CheckID: "X-1", Mode: "local", Severity: Medium, Target: "/a", Title: "t", Detail: "line1\nline2\tcol\\x\r", Reference: "https://r"},
		{CheckID: "X-2", Mode: "remote", Severity: Info, Target: "https://idp", Title: "t2"},
	}
	var b strings.Builder
	if err := WriteTSV(&b, fs); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("want header + 2 rows, got %d lines:\n%s", len(lines), b.String())
	}
	cols := strings.Split(lines[1], "\t")
	if len(cols) != 7 {
		t.Fatalf("want 7 columns, got %d: %q", len(cols), lines[1])
	}
	if cols[2] != "medium" || cols[5] != `line1\nline2\tcol\\x\r` {
		t.Errorf("bad row: %q", cols)
	}
}
