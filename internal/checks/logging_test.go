package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

func loggingHome(t *testing.T, props, logback string) string {
	t.Helper()
	home := testidp.Home(t, props)
	testidp.Write(t, home, "conf/logback.xml", []byte(logback), 0o644)
	return home
}

func runLoggingOn(t *testing.T, home string) []finding.Finding {
	t.Helper()
	fs, err := Logging.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestLoggingLevels(t *testing.T) {
	noMessageLogger := strings.Replace(testidp.ShippedLogback,
		`<logger name="PROTOCOL_MESSAGE" level="${idp.loglevel.messages}" />`, "", 1)

	for name, tc := range map[string]struct {
		props, logback string
		want001        int
		want002        int
	}{
		"shipped defaults":          {"idp.loghistory = 7\n", testidp.ShippedLogback, 0, 0},
		"encryption DEBUG":          {"idp.loglevel.encryption = DEBUG\n", testidp.ShippedLogback, 2, 0},
		"idp DEBUG":                 {"idp.loglevel.idp = DEBUG\n", testidp.ShippedLogback, 0, 1},
		"root DEBUG, logger absent": {"idp.loglevel.root = DEBUG\n", noMessageLogger, 1, 1},
		"messages TRACE hard-coded": {"", strings.Replace(testidp.ShippedLogback,
			`level="${idp.loglevel.messages}"`, `level="TRACE"`, 1), 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			fs := runLoggingOn(t, loggingHome(t, tc.props, tc.logback))
			if got := severities(fs, "LOCAL-LOG-001"); len(got) != tc.want001 {
				t.Errorf("LOCAL-LOG-001: got %v, want %d", got, tc.want001)
			}
			if got := severities(fs, "LOCAL-LOG-002"); len(got) != tc.want002 {
				t.Errorf("LOCAL-LOG-002: got %v, want %d", got, tc.want002)
			}
			for _, f := range fs {
				if f.CheckID == "LOCAL-LOG-001" && f.Severity != finding.High || f.CheckID == "LOCAL-LOG-002" && f.Severity != finding.Low {
					t.Errorf("wrong severity: %+v", f)
				}
			}
		})
	}
}

func TestLoggingRetention(t *testing.T) {
	for props, want := range map[string]int{
		"":                       1, // shipped default 180
		"idp.loghistory = 7\n":   0,
		"idp.loghistory = abc\n": 0,
	} {
		fs := runLoggingOn(t, loggingHome(t, props, testidp.ShippedLogback))
		got := severities(fs, "LOCAL-LOG-003")
		if len(got) != want || (want == 1 && got[0] != finding.Info) {
			t.Errorf("%q: got %v, want %d info", props, got, want)
		}
	}
}

func TestLoggingMissingLogback(t *testing.T) {
	home := testidp.Home(t, "")
	os.Remove(filepath.Join(home, "conf", "logback.xml"))
	if _, err := Logging.Run(Target{IdPHome: home}); err == nil || !strings.Contains(err.Error(), "logback.xml") {
		t.Errorf("got %v", err)
	}
}
