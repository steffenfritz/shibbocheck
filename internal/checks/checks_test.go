package checks

import (
	"errors"
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/finding"
)

func TestRunAllContinuesAfterError(t *testing.T) {
	ran := 0
	cs := []Check{
		{ID: "FAIL-1", Run: func(Target) ([]finding.Finding, error) { ran++; return nil, errors.New("unreadable") }},
		{ID: "OK-1", Run: func(Target) ([]finding.Finding, error) {
			ran++
			return []finding.Finding{{CheckID: "OK-1", Severity: finding.Low}}, nil
		}},
	}
	fs, errs := RunAll(cs, Target{})
	if ran != 2 {
		t.Errorf("ran %d checks, want 2", ran)
	}
	if len(fs) != 1 || fs[0].CheckID != "OK-1" {
		t.Errorf("findings: %+v", fs)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "FAIL-1") {
		t.Errorf("errors: %v", errs)
	}
}
