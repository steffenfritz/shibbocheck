package checks

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

type fakeResp struct {
	status  int
	headers map[string][]string
	body    string
	spoof   *fakeResp // served instead when X-Forwarded-For is 127.0.0.1
}

// fakeIdP serves the given paths (path with query as key); others get 404.
// It records method, path and user agent of every request, plus the
// forwarded headers when set.
func fakeIdP(t *testing.T, routes map[string]fakeResp) (*url.URL, *[]string) {
	t.Helper()
	var log []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := r.Method + " " + r.URL.RequestURI() + " " + r.UserAgent()
		if x := r.Header.Get("X-Forwarded-For"); x != "" {
			l += " xff=" + x + " fwd=" + r.Header.Get("Forwarded")
		}
		log = append(log, l)
		resp, ok := routes[r.URL.RequestURI()]
		if !ok {
			resp = fakeResp{status: 404, body: "not found"}
		}
		if resp.spoof != nil && r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			resp = *resp.spoof
		}
		for k, vs := range resp.headers {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		if resp.status == 0 {
			resp.status = 200
		}
		w.WriteHeader(resp.status)
		w.Write([]byte(resp.body))
	}))
	t.Cleanup(srv.Close)
	oc, od := remoteClient, remoteDelay
	c := srv.Client()
	c.CheckRedirect = oc.CheckRedirect
	c.Timeout = oc.Timeout
	or := remoteRoots
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	remoteClient, remoteDelay, remoteRoots = c, 0, pool
	t.Cleanup(func() { remoteClient, remoteDelay, remoteRoots, remoteSkipVerify = oc, od, or, false })
	u, _ := url.Parse(srv.URL + "/ignored/path")
	return u, &log
}

const (
	pSSO      = "/idp/profile/SAML2/Redirect/SSO?SAMLRequest=shibbocheck"
	pNotFound = "/idp/shibbocheck-not-found"
)

// hardened is an IdP that exposes nothing: HSTS and a proper session cookie.
func hardened() map[string]fakeResp {
	h := map[string][]string{"Strict-Transport-Security": {"max-age=15768000"}}
	return map[string]fakeResp{
		"/idp/":       {status: 404, headers: h},
		"/idp/status": {status: 200, headers: h, body: "<html>Web Login Service - Access Denied</html>"},
		pSSO: {status: 500, body: "<html>Web Login Service - Stale Request</html>", headers: map[string][]string{
			"Strict-Transport-Security": {"max-age=15768000"},
			"Set-Cookie":                {"__Host-shib_idp_session=secretvalue; Path=/; Secure; HttpOnly; SameSite=None"},
		}},
	}
}

func runRemote(t *testing.T, c Check, routes map[string]fakeResp) []finding.Finding {
	t.Helper()
	u, _ := fakeIdP(t, routes)
	fs, err := c.Run(Target{URL: u})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestRemoteGet(t *testing.T) {
	u, log := fakeIdP(t, map[string]fakeResp{
		"/r":   {status: 302, headers: map[string][]string{"Location": {"/elsewhere"}}},
		"/big": {body: strings.Repeat("x", remoteMaxBody+100)},
	})
	r, err := remoteGet(u, "/r")
	if err != nil || r.status != 302 {
		t.Fatalf("redirect must be returned as is: %+v, %v", r, err)
	}
	r, _ = remoteGet(u, "/big")
	if len(r.body) != remoteMaxBody {
		t.Errorf("body length %d, want %d", len(r.body), remoteMaxBody)
	}
	for _, l := range *log {
		if !strings.HasPrefix(l, "GET ") || !strings.HasSuffix(l, " shibbocheck") {
			t.Errorf("request %q: want GET with User-Agent shibbocheck", l)
		}
	}
	if len(*log) != 2 {
		t.Errorf("redirect was followed: %v", *log)
	}

	remoteDelay = 50 * time.Millisecond
	start := time.Now()
	remoteGet(u, "/r")
	remoteGet(u, "/r")
	if d := time.Since(start); d < 50*time.Millisecond {
		t.Errorf("two requests took %v, want at least the delay", d)
	}
}

func TestRemoteGetUnreachable(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	u, _ := url.Parse("https://" + addr)
	_, err := remoteGet(u, "/idp/status")
	if err == nil || !strings.Contains(err.Error(), "https://"+addr+"/idp/status") {
		t.Errorf("want error naming the URL, got %v", err)
	}
}

func TestRemoteHTTPPaths(t *testing.T) {
	u, log := fakeIdP(t, hardened())
	if _, err := RemoteHTTP.Run(Target{URL: u}); err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, l := range *log {
		paths = append(paths, strings.Fields(l)[1])
	}
	// hardened denies status and metrics, so both get one spoofed retry.
	want := append(slices.Clone(remoteHTTPPaths), "/idp/status", "/idp/profile/admin/metrics")
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("requested %v, want %v", paths, want)
	}
	for _, l := range (*log)[len(remoteHTTPPaths):] {
		if !strings.HasSuffix(l, ` xff=127.0.0.1 fwd=for="127.0.0.1"`) {
			t.Errorf("retry %q: want both forwarded headers", l)
		}
	}
}

func TestRemoteHTTPForwardedBypass(t *testing.T) {
	statusBody := "### Identity Provider Information\nidp_version: 5.3.0\n"
	denied := "<html>Web Login Service - Access Denied</html>"
	for name, tc := range map[string]struct {
		status, metrics fakeResp
		want            []string
		retries         int
	}{
		"status bypass": {fakeResp{body: denied, spoof: &fakeResp{body: statusBody}}, fakeResp{status: 404},
			[]string{"REMOTE-HTTP-011 /idp/status"}, 2},
		"metrics bypass": {fakeResp{body: denied}, fakeResp{status: 403, spoof: &fakeResp{body: `{"gauges":{}}`}},
			[]string{"REMOTE-HTTP-011 /idp/profile/admin/metrics"}, 2},
		"header ignored": {fakeResp{body: denied}, fakeResp{status: 403}, nil, 2},
		"already open":   {fakeResp{body: statusBody}, fakeResp{body: `{"gauges":{}}`}, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			m := hardened()
			m["/idp/status"], m["/idp/profile/admin/metrics"] = tc.status, tc.metrics
			u, log := fakeIdP(t, m)
			fs, err := RemoteHTTP.Run(Target{URL: u})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range fs {
				if f.CheckID == "REMOTE-HTTP-011" {
					if f.Severity != finding.High {
						t.Errorf("severity %s, want high", f.Severity)
					}
					got = append(got, f.CheckID+" "+strings.TrimPrefix(f.Target, remoteBase(u)))
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if n := len(*log) - len(remoteHTTPPaths); n != tc.retries {
				t.Errorf("%d spoofed retries, want %d", n, tc.retries)
			}
		})
	}
}

func TestRemoteHTTP(t *testing.T) {
	with := func(mod func(m map[string]fakeResp)) map[string]fakeResp {
		m := hardened()
		mod(m)
		return m
	}
	hsts := map[string][]string{"Strict-Transport-Security": {"max-age=15768000"}}
	for name, tc := range map[string]struct {
		routes map[string]fakeResp
		want   []string
	}{
		"hardened": {hardened(), nil},
		"status open": {with(func(m map[string]fakeResp) {
			m["/idp/status"] = fakeResp{body: "### Operating Environment Information\n### Identity Provider Information\nidp_version: 5.3.0\n"}
		}), []string{"REMOTE-HTTP-001/medium"}},
		"status non-200": {with(func(m map[string]fakeResp) {
			m["/idp/status"] = fakeResp{status: 403, body: "idp_version: 5.3.0"}
		}), nil},
		"metrics JSON": {with(func(m map[string]fakeResp) {
			m["/idp/profile/admin/metrics"] = fakeResp{body: `{"version":"4.0.0","gauges":{}}`}
		}), []string{"REMOTE-HTTP-002/medium"}},
		"metrics HTML": {with(func(m map[string]fakeResp) {
			m["/idp/profile/admin/metrics"] = fakeResp{body: "<html>error</html>"}
		}), nil},
		"Tomcat error page": {with(func(m map[string]fakeResp) {
			m[pNotFound] = fakeResp{status: 404, body: "<h3>Apache Tomcat/10.1.34</h3>"}
		}), []string{"REMOTE-HTTP-003/low"}},
		"X-Powered-By": {with(func(m map[string]fakeResp) {
			m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"X-Powered-By": {"Servlet/6.0"}, "Strict-Transport-Security": {"max-age=1"}}}
		}), []string{"REMOTE-HTTP-003/low"}},
		"Server Apache without version": {with(func(m map[string]fakeResp) {
			m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"Server": {"Apache"}, "Strict-Transport-Security": {"max-age=1"}}}
		}), []string{"REMOTE-HTTP-010/info"}},
		"Apache-Coyote is Tomcat": {with(func(m map[string]fakeResp) {
			m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"Server": {"Apache-Coyote"}, "Strict-Transport-Security": {"max-age=1"}}}
		}), nil},
		"Via header": {with(func(m map[string]fakeResp) {
			m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"Via": {"1.1 proxy"}, "Strict-Transport-Security": {"max-age=1"}}}
		}), []string{"REMOTE-HTTP-010/info"}},
		"stack trace": {with(func(m map[string]fakeResp) {
			m[pSSO] = fakeResp{status: 500, headers: m[pSSO].headers, body: "java.lang.NullPointerException\n\tat org.opensaml.saml.Foo.bar(Foo.java:12)"}
		}), []string{"REMOTE-HTTP-004/medium"}},
		"no HSTS": {map[string]fakeResp{pSSO: {headers: map[string][]string{"Set-Cookie": {"__Host-shib_idp_session=v; Secure; HttpOnly; SameSite=None"}}}},
			[]string{"REMOTE-HTTP-005/low"}},
		"HSTS max-age 0": {map[string]fakeResp{pSSO: {headers: map[string][]string{
			"Strict-Transport-Security": {"max-age=0"}, "Set-Cookie": {"__Host-shib_idp_session=v; Secure; HttpOnly; SameSite=None"}}}},
			[]string{"REMOTE-HTTP-005/low"}},
		"insecure JSESSIONID": {with(func(m map[string]fakeResp) {
			m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"Set-Cookie": {"JSESSIONID=abc123; Path=/idp; HttpOnly"}, "Strict-Transport-Security": {"max-age=1"}}}
		}), []string{"REMOTE-HTTP-006/medium", "REMOTE-HTTP-008/info"}},
		"cookie without HttpOnly": {with(func(m map[string]fakeResp) {
			m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"Set-Cookie": {"__Host-JSESSIONID=abc; Path=/; Secure; SameSite=None"}, "Strict-Transport-Security": {"max-age=1"}}}
		}), []string{"REMOTE-HTTP-007/low"}},
		"no cookies": {map[string]fakeResp{"/idp/": {headers: hsts}}, []string{"REMOTE-HTTP-009/info"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := aclIDs(runRemote(t, RemoteHTTP, tc.routes)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRemoteHTTPDetails(t *testing.T) {
	m := hardened()
	m["/idp/status"] = fakeResp{body: "idp_version: 5.3.0\n"}
	m["/idp/"] = fakeResp{status: 404, headers: map[string][]string{"Set-Cookie": {"JSESSIONID=topsecret42; Path=/idp"}}}
	fs := runRemote(t, RemoteHTTP, m)
	for _, f := range fs {
		if strings.Contains(f.Title+f.Detail+f.Target, "topsecret42") || strings.Contains(f.Title+f.Detail+f.Target, "secretvalue") {
			t.Errorf("cookie value leaked: %+v", f)
		}
		if f.Mode != "remote" {
			t.Errorf("mode %q", f.Mode)
		}
		if f.CheckID == "REMOTE-HTTP-001" && (!strings.Contains(f.Title, "5.3.0") || !strings.Contains(f.Detail, "DFN monitoring")) {
			t.Errorf("status finding should name version and DFN hint: %+v", f)
		}
	}
}

func certB64(t *testing.T, o testidp.CertOpts) string {
	t.Helper()
	b, _ := pem.Decode(testidp.CertPEM(t, o))
	return base64.StdEncoding.EncodeToString(b.Bytes)
}

func mdXML(signing, encryption, sso string) string {
	return `<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.org/idp/shibboleth">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
` + signing + `
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + encryption + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + sso + `"/>
  </IDPSSODescriptor>
</EntityDescriptor>`
}

func TestRemoteMetadata(t *testing.T) {
	good := certB64(t, testidp.CertOpts{Key: testidp.RSA3072()})
	expired := certB64(t, testidp.CertOpts{Key: testidp.RSA3072(), NotBefore: time.Now().Add(-400 * day), NotAfter: time.Now().Add(-day)})
	https := "https://idp.example.org/idp/profile/SAML2/Redirect/SSO"
	for name, tc := range map[string]struct {
		resp fakeResp
		want []string
	}{
		"not served":      {fakeResp{status: 404}, []string{"REMOTE-MD-001/info"}},
		"HTML":            {fakeResp{body: "<html><body>hello</body></html>"}, []string{"REMOTE-MD-001/info"}},
		"garbage":         {fakeResp{body: "not xml at all"}, []string{"REMOTE-MD-001/info"}},
		"good":            {fakeResp{body: mdXML(good, good, https)}, nil},
		"expired signing": {fakeResp{body: mdXML(expired, good, https)}, []string{"REMOTE-CERT-002/critical"}},
		"shared expired":  {fakeResp{body: mdXML(expired, expired, https)}, []string{"REMOTE-CERT-002/critical"}},
		"http SSO":        {fakeResp{body: mdXML(good, good, "http://idp.example.org/idp/profile/SAML2/Redirect/SSO")}, []string{"REMOTE-MD-002/medium"}},
	} {
		t.Run(name, func(t *testing.T) {
			var fs []finding.Finding
			for _, f := range runRemote(t, RemoteMetadata, map[string]fakeResp{"/idp/shibboleth": tc.resp}) {
				if f.CheckID != "REMOTE-CERT-010" { // test certs are PKCS#1 v1.5 signed (BSI hint)
					fs = append(fs, f)
				}
			}
			if got := aclIDs(fs); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if name == "shared expired" && !strings.Contains(fs[0].Target, "encryption, signing certificate") {
				t.Errorf("shared certificate target should name both uses: %q", fs[0].Target)
			}
			for _, f := range fs {
				if strings.HasPrefix(f.CheckID, "REMOTE-CERT-") && (!strings.Contains(f.Detail, "idp-metadata.xml") || !certFPRE.MatchString(f.Detail)) {
					t.Errorf("%s detail lacks source file or fingerprint: %q", f.CheckID, f.Detail)
				}
			}
		})
	}
}

var certFPRE = regexp.MustCompile(`SHA-256 ([0-9A-F]{2}:){31}[0-9A-F]{2} `)

func TestRemoteRegistered(t *testing.T) {
	m := hardened()
	m["/idp/status"] = fakeResp{body: "idp_version: 5.3.0\n"}
	u, _ := fakeIdP(t, m)
	fs, errs := RunAll(Remote, Target{URL: u})
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	got := aclIDs(fs)
	if !reflect.DeepEqual(got, []string{"REMOTE-HTTP-001/medium", "REMOTE-MD-001/info", "REMOTE-TLS-009/info", "REMOTE-TLS-012/info"}) {
		t.Errorf("got %v", got)
	}
}

// An untrusted server certificate is reported by REMOTE-TLS, and the GET checks still run.
func TestRemoteUntrustedCertificate(t *testing.T) {
	m := hardened()
	m["/idp/status"] = fakeResp{body: "idp_version: 5.3.0\n"}
	u, _ := fakeIdP(t, m)
	remoteRoots = x509.NewCertPool() // trusts nothing
	remoteClient = &http.Client{Timeout: remoteClient.Timeout, CheckRedirect: remoteClient.CheckRedirect}

	if _, err := remoteGet(u, "/idp/status"); err == nil {
		t.Fatal("GET must validate the certificate before REMOTE-TLS reported it")
	}
	fs, errs := RunAll(Remote, Target{URL: u})
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	got := aclIDs(fs)
	if !slices.Contains(got, "REMOTE-TLS-001/high") || !slices.Contains(got, "REMOTE-HTTP-001/medium") {
		t.Errorf("want REMOTE-TLS-001 and the HTTP findings, got %v", got)
	}
}
