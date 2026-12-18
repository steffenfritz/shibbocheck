package checks

import (
	"encoding/xml"
	"errors"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const (
	refDFNIdM      = "https://doku.tid.dfn.de/de:shibidp:config-idm"
	refShibLDAPAut = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199505688"
)

// LDAP checks TLS and certificate validation of the LDAP/AD connections (LOCAL-LDAP-*).
// shortcut: only properties and conf/attribute-resolver*.xml are read; connectors
// configured fully in XML are not evaluated. Upgrade if users report it.
var LDAP = Check{ID: "LOCAL-LDAP", Run: runLDAP}

type ldapConn struct{ url, startTLS, sslConfig, trust string }

func ldapFinding(id string, sev finding.Severity, target, title, detail string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: refDFNIdM}
}

func runLDAP(t Target) ([]finding.Finding, error) {
	props, err := idp.LoadProperties(t.IdPHome)
	if err != nil {
		return nil, err
	}
	get := func(key, fallback string) string {
		v, ok := props[key]
		if !ok {
			return fallback
		}
		return strings.TrimSpace(expandProps(v, t.IdPHome, props))
	}
	conn := func(prefix string, base ldapConn) ldapConn {
		return ldapConn{
			url:       get(prefix+"ldapURL", base.url),
			startTLS:  get(prefix+"useStartTLS", base.startTLS),
			sslConfig: get(prefix+"sslConfig", base.sslConfig),
			trust:     get(prefix+"trustCertificates", base.trust),
		}
	}
	authn := conn("idp.authn.LDAP.", ldapConn{startTLS: "true", sslConfig: "certificateTrust"})
	resolver := conn("idp.attribute.resolver.LDAP.", authn)
	for _, c := range []*ldapConn{&authn, &resolver} {
		if c.trust == "undefined" { // Shibboleth's "unset" in the shipped ldap.properties
			c.trust = ""
		}
	}

	var out []finding.Finding
	out = append(out, checkLDAPConn(t.IdPHome, "conf/ldap.properties (authentication)", authn)...)
	if resolver != authn {
		out = append(out, checkLDAPConn(t.IdPHome, "conf/ldap.properties (attribute resolution)", resolver)...)
	}

	files, err := filepath.Glob(filepath.Join(t.IdPHome, "conf", "attribute-resolver*.xml"))
	if err != nil {
		return out, err
	}
	for _, path := range files {
		rel := filepath.ToSlash(filepath.Join("conf", filepath.Base(path)))
		err := scanXML(path, func(e xml.StartElement) {
			if strings.EqualFold(strings.TrimSpace(attrValue(e, "disableHostnameVerification")), "true") {
				out = append(out, ldapFinding("LOCAL-LDAP-004", finding.High, rel+" (connector "+attrValue(e, "id")+")",
					"LDAP host name verification disabled",
					"disableHostnameVerification=\"true\" accepts any certificate from a trusted CA, whatever host it was issued for; DFN requires the IdM host name in the certificate"))
			}
		}, func(xml.EndElement) {}, nil)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

func checkLDAPConn(idpHome, target string, c ldapConn) []finding.Finding {
	if c.url == "" {
		return nil
	}
	ssl := strings.ToLower(c.sslConfig)
	plain := ssl == "disabled"
	loopback := true
	for _, u := range strings.Fields(c.url) {
		p, err := url.Parse(u)
		if err != nil {
			loopback = false
			continue
		}
		if strings.EqualFold(p.Scheme, "ldap") && strings.EqualFold(c.startTLS, "false") {
			plain = true
		}
		host := p.Hostname()
		if a, err := netip.ParseAddr(host); !(strings.EqualFold(host, "localhost") || err == nil && a.IsLoopback()) {
			loopback = false
		}
	}
	if plain {
		sev, note := finding.High, "the bind password and every user password cross the network in clear text"
		if loopback {
			sev, note = finding.Info, "the directory is on the same host; if LDAP is not used, remove the setting"
		}
		return []finding.Finding{ldapFinding("LOCAL-LDAP-001", sev, target, "LDAP connection without TLS: "+c.url,
			"use ldaps:// or StartTLS (useStartTLS = true) and do not set sslConfig = disabled; "+note)}
	}
	if loopback { // traffic stays on the host; also the shipped default
		return nil
	}

	switch ssl {
	case "jvmtrust":
		return []finding.Finding{ldapFinding("LOCAL-LDAP-002", finding.Medium, target, "LDAP server certificate trusted via the Java cacerts",
			"sslConfig = jvmTrust accepts any public CA; DFN requires the root certificate of the directory's PKI in trustCertificates (Shibboleth calls jvmTrust bad practice, "+refShibLDAPAut+")")}
	case "certificatetrust":
		if c.trust == "" {
			return []finding.Finding{ldapFinding("LOCAL-LDAP-003", finding.Medium, target, "LDAP trust anchor not configured",
				"sslConfig = certificateTrust needs trustCertificates pointing to the root certificate of the directory's PKI")}
		}
		path, err := idp.ResolvePath(idpHome, "trustCertificates", c.trust)
		if err != nil {
			return []finding.Finding{ldapFinding("LOCAL-LDAP-003", finding.Medium, target, "LDAP trust anchor cannot be resolved", err.Error())}
		}
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			return []finding.Finding{ldapFinding("LOCAL-LDAP-003", finding.Medium, target, "LDAP trust anchor file missing: "+path,
				"trustCertificates points to a file that does not exist; the LDAP connection cannot be validated")}
		}
	}
	return nil
}
