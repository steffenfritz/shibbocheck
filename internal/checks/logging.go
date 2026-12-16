package checks

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const refDFNLog = "https://doku.tid.dfn.de/de:shibidp:config-log"

// Logging checks log levels and log retention (LOCAL-LOG-*).
var Logging = Check{ID: "LOCAL-LOG", Run: runLogging}

func isDebug(level string) bool {
	return level == "DEBUG" || level == "TRACE" || level == "ALL"
}

func runLogging(t Target) ([]finding.Finding, error) {
	levels, vars, err := idp.LogLevels(t.IdPHome)
	if err != nil {
		return nil, err
	}
	effective := func(logger string) string {
		if l, ok := levels[logger]; ok {
			return l
		}
		return levels[""] // inherits root
	}
	var out []finding.Finding
	add := func(id string, sev finding.Severity, target, title, detail string) {
		out = append(out, finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: refDFNLog})
	}

	for _, l := range []struct{ name, what string }{
		{"PROTOCOL_MESSAGE", "inbound and outbound SAML messages"},
		{"org.opensaml.saml.saml2.encryption.Encrypter", "assertions before encryption, in clear text"},
		{"org.opensaml.saml.saml2.encryption.Decrypter", "decrypted assertions, in clear text"},
	} {
		if lvl := effective(l.name); isDebug(lvl) {
			add("LOCAL-LOG-001", finding.High, "logger "+l.name,
				"Personal data written to log: "+l.name+" at "+lvl,
				"logs "+l.what+" including user attributes; set idp.loglevel.messages / idp.loglevel.encryption to INFO in production")
		}
	}
	for _, l := range []struct{ name, label string }{
		{"net.shibboleth.idp", "net.shibboleth.idp"},
		{"org.opensaml.saml", "org.opensaml.saml"},
		{"", "root"},
	} {
		if lvl := effective(l.name); isDebug(lvl) {
			add("LOCAL-LOG-002", finding.Low, "logger "+l.label,
				"Debug logging enabled: "+l.label+" at "+lvl,
				"debug output in production can contain personal data and fills the logs; use INFO")
		}
	}

	if days, err := strconv.Atoi(strings.TrimSpace(vars["idp.loghistory"])); err == nil && days > 7 {
		add("LOCAL-LOG-003", finding.Info, "idp.loghistory",
			fmt.Sprintf("Logs are kept for %d days", days),
			"DFN suggests e.g. 7 days for data protection reasons; agree on the period with your data protection officer")
	}
	return out, nil
}
