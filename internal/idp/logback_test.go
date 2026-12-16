package idp

import (
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

func TestLogLevelsShipped(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/idp.properties", "idp.encryption.config = shibboleth.EncryptionConfiguration.GCM\n")
	write(t, home, "conf/logback.xml", testidp.ShippedLogback)
	levels, vars, err := LogLevels(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "net.shibboleth.idp", "PROTOCOL_MESSAGE", "org.opensaml.saml.saml2.encryption.Decrypter"} {
		if levels[name] != "INFO" {
			t.Errorf("%q: got %q, want INFO", name, levels[name])
		}
	}
	if _, ok := levels["Shibboleth-Audit.Password"]; ok {
		t.Error("commented-out logger must be ignored")
	}
	if vars["idp.loghistory"] != "180" || vars["idp.logfiles"] != home+"/logs" {
		t.Errorf("vars: history %q, logfiles %q", vars["idp.loghistory"], vars["idp.logfiles"])
	}
}

func TestLogLevelsFromProperties(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/idp.properties", "idp.loglevel.messages = debug\nidp.loghistory = 7\n")
	write(t, home, "conf/logback.xml", testidp.ShippedLogback)
	levels, vars, err := LogLevels(home)
	if err != nil {
		t.Fatal(err)
	}
	if levels["PROTOCOL_MESSAGE"] != "DEBUG" || vars["idp.loghistory"] != "7" {
		t.Errorf("got level %q, history %q", levels["PROTOCOL_MESSAGE"], vars["idp.loghistory"])
	}
}

func TestLogLevelsHardCoded(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/logback.xml", strings.Replace(testidp.ShippedLogback,
		`name="PROTOCOL_MESSAGE" level="${idp.loglevel.messages}"`, `name="PROTOCOL_MESSAGE" level="TRACE"`, 1))
	levels, _, err := LogLevels(home)
	if err != nil {
		t.Fatal(err) // a missing idp.properties is ignored, as logback does
	}
	if levels["PROTOCOL_MESSAGE"] != "TRACE" {
		t.Errorf("got %q", levels["PROTOCOL_MESSAGE"])
	}
}

func TestSubst(t *testing.T) {
	vars := map[string]string{"a": "1", "home": "/h"}
	for in, want := range map[string]string{
		"${a}":               "1",
		"x${a}y":             "x1y",
		"${b:-2}":            "2",
		"${b:-${home}/logs}": "/h/logs",
		"${b}":               "${b}",
		"${a:-ignored}":      "1",
		"${unbalanced":       "${unbalanced",
		"plain":              "plain",
	} {
		if got := subst(in, vars); got != want {
			t.Errorf("subst(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLogLevelsMissingFile(t *testing.T) {
	if _, _, err := LogLevels(t.TempDir()); err == nil || !strings.Contains(err.Error(), "logback.xml") {
		t.Errorf("got %v", err)
	}
}
