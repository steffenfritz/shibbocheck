package checks

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
)

const (
	refDFNInstall  = "https://doku.tid.dfn.de/de:shibidp:install"
	refDFNHTTP     = "https://doku.tid.dfn.de/de:shibidp:prepare-http"
	refShibAdmin   = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199510151/AdministrativeConfiguration"
	refShibSession = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199508797/SecurityConfiguration"
	allowedHint    = "expected if this host is in the IdP's admin network or the DFN monitoring network (DFN requires status access for both); otherwise restrict it in conf/access-control.xml"
)

// RemoteHTTP checks what the IdP exposes over HTTP (REMOTE-HTTP-*).
var RemoteHTTP = Check{ID: "REMOTE-HTTP", Run: runRemoteHTTP}

var remoteHTTPPaths = []string{
	"/idp/",
	"/idp/status",
	"/idp/profile/admin/metrics",
	"/idp/profile/SAML2/Redirect/SSO?SAMLRequest=shibbocheck", // invalid request: IdP error page
	"/idp/shibbocheck-not-found",                              // container error page
}

var (
	bannerRE    = regexp.MustCompile(`Apache Tomcat/[0-9][\w.]*|Jetty:// ?[0-9][\w.]*`)
	stackRE     = regexp.MustCompile(`(?m)\bat (?:java|javax|jakarta|org|net|com)\.[\w$.]+\(|java\.lang\.\w*Exception`)
	idpVerRE    = regexp.MustCompile(`(?m)^idp_version:\s*(\S+)`)
	frontEndRE  = regexp.MustCompile(`(?i)apache|nginx|microsoft-iis|litespeed|caddy`)
	hstsAgeRE   = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)`)
	digitRE     = regexp.MustCompile(`[0-9]`)
	statusMarks = [][]byte{[]byte("### Identity Provider Information"), []byte("idp_version:")}
)

func remoteFinding(id string, sev finding.Severity, target, title, detail, ref string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "remote", Severity: sev, Target: target, Title: title, Detail: detail, Reference: ref}
}

func runRemoteHTTP(t Target) ([]finding.Finding, error) {
	var rs []*remoteResp
	for _, p := range remoteHTTPPaths {
		r, err := remoteGet(t.URL, p)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	base := remoteBase(t.URL)
	var out []finding.Finding
	add := func(id string, sev finding.Severity, target, title, detail, ref string) {
		out = append(out, remoteFinding(id, sev, target, title, detail, ref))
	}

	status, metrics := rs[1], rs[2]
	if statusOpen(status) {
		title := "IdP status page reachable"
		if m := idpVerRE.FindSubmatch(status.body); m != nil {
			title += " (IdP " + string(m[1]) + ")"
		}
		add("REMOTE-HTTP-001", finding.Medium, status.url, title,
			"the status page shows versions, modules, metadata sources and reload errors; "+allowedHint, refDFNInstall)
	}
	if metricsOpen(metrics) {
		add("REMOTE-HTTP-002", finding.Medium, metrics.url, "IdP metrics reachable",
			"the metrics endpoint shows version, uptime and internals; "+allowedHint, refShibAdmin)
	}
	// Denied admin endpoints get one retry claiming to come from loopback, the
	// shipped AccessByIPAddress range (CSBW warning 2026-11-11).
	for _, a := range []struct {
		r    *remoteResp
		open func(*remoteResp) bool
	}{{status, statusOpen}, {metrics, metricsOpen}} {
		if a.open(a.r) {
			continue
		}
		r, err := remoteGet(t.URL, strings.TrimPrefix(a.r.url, base), "X-Forwarded-For", "127.0.0.1", "Forwarded", `for="127.0.0.1"`)
		if err != nil {
			return nil, err
		}
		if a.open(r) {
			add("REMOTE-HTTP-011", finding.High, r.url, "Admin access control bypassed with a spoofed X-Forwarded-For header",
				"denied normally, but reachable when the request claims to come from 127.0.0.1: the IP access control trusts a client-supplied Forwarded/X-Forwarded-For header, so resolvertest and every other IP-restricted admin flow are exposed the same way; discard incoming Forwarded and X-Forwarded-* headers at the front end and set them only there", refShibAdmin)
		}
	}

	var banners []string
	for _, r := range rs {
		for _, s := range r.header.Values("Server") {
			if digitRE.MatchString(s) {
				banners = append(banners, "Server: "+s)
			}
		}
		for _, s := range r.header.Values("X-Powered-By") {
			banners = append(banners, "X-Powered-By: "+s)
		}
		for _, m := range bannerRE.FindAll(r.body, -1) {
			banners = append(banners, string(m))
		}
	}
	if len(banners) > 0 {
		slices.Sort(banners)
		add("REMOTE-HTTP-003", finding.Low, base, "Software versions disclosed",
			strings.Join(slices.Compact(banners), "; ")+"; hide versions (e.g. Apache ServerTokens Prod, custom error pages)", refDFNHTTP)
	}
	for _, r := range rs {
		if stackRE.Match(r.body) {
			add("REMOTE-HTTP-004", finding.Medium, r.url, "Java stack trace on error page",
				"stack traces reveal software, versions and internal structure; configure error pages without details", refDFNHTTP)
		}
	}

	hsts := false
	for _, r := range rs {
		for _, h := range r.header.Values("Strict-Transport-Security") {
			if m := hstsAgeRE.FindStringSubmatch(h); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
					hsts = true
				}
			}
		}
	}
	if !hsts {
		add("REMOTE-HTTP-005", finding.Low, base, "No HSTS header",
			"without Strict-Transport-Security, browsers may contact the IdP over plain HTTP first; set e.g. max-age=15768000", refDFNHTTP)
	}

	out = append(out, cookieRules(base, rs)...)

	for _, r := range rs {
		srv := r.header.Get("Server")
		via := r.header.Get("Via")
		if (srv != "" && frontEndRE.MatchString(srv) && !strings.Contains(srv, "Coyote")) || via != "" {
			what := srv
			if via != "" {
				what = "Via: " + via
			}
			add("REMOTE-HTTP-010", finding.Info, base, "Front-end web server detected: "+what,
				"a web server or proxy sits in front of Jetty/Tomcat; TLS and header findings belong to its configuration", refDFNHTTP)
			break
		}
	}
	return out, nil
}

func statusOpen(r *remoteResp) bool {
	return r.status == http.StatusOK && slices.ContainsFunc(statusMarks, func(m []byte) bool { return bytes.Contains(r.body, m) })
}

func metricsOpen(r *remoteResp) bool {
	var obj map[string]any
	return r.status == http.StatusOK && json.Unmarshal(r.body, &obj) == nil
}

// cookieRules checks session cookies; values are never reported.
func cookieRules(base string, rs []*remoteResp) []finding.Finding {
	var out []finding.Finding
	seen := map[string]bool{}
	for _, r := range rs {
		for _, line := range r.header.Values("Set-Cookie") {
			c, err := http.ParseSetCookie(line)
			if err != nil || seen[c.Name] {
				continue
			}
			name := strings.TrimPrefix(strings.TrimPrefix(c.Name, "__Host-"), "__Secure-")
			if name != "JSESSIONID" && !strings.Contains(name, "shib_idp_session") {
				continue
			}
			seen[c.Name] = true
			target := base + " (cookie " + c.Name + ")"
			if !c.Secure {
				out = append(out, remoteFinding("REMOTE-HTTP-006", finding.Medium, target, "Session cookie "+c.Name+" without Secure",
					"the cookie may be sent over plain HTTP; set idp.cookie.secure = true and the container's secure flag", refShibSession))
			}
			if !c.HttpOnly {
				out = append(out, remoteFinding("REMOTE-HTTP-007", finding.Low, target, "Session cookie "+c.Name+" without HttpOnly",
					"scripts can read the cookie; set HttpOnly", refShibSession))
			}
			if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
				out = append(out, remoteFinding("REMOTE-HTTP-008", finding.Info, target, "Session cookie "+c.Name+" without SameSite",
					"browsers apply their own default; SAML POST bindings need SameSite=None with Secure", refShibSession))
			}
		}
	}
	if len(seen) == 0 {
		out = append(out, remoteFinding("REMOTE-HTTP-009", finding.Info, base, "Session cookies not checked",
			"no response set JSESSIONID or the IdP session cookie; cookie attributes could not be checked", refShibSession))
	}
	return out
}
