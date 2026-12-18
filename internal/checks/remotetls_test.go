package checks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

type pki struct {
	root, inter       *x509.Certificate
	rootKey, interKey *ecdsa.PrivateKey
}

func mkCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{}
	p.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.interKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := func(n int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-day), NotAfter: time.Now().Add(3650 * day)}
	}
	p.root = mkCert(t, ca(1, "Test Root"), ca(1, "Test Root"), &p.rootKey.PublicKey, p.rootKey)
	p.inter = mkCert(t, ca(2, "Test Intermediate"), p.root, &p.interKey.PublicKey, p.rootKey)
	return p
}

// leaf returns a server certificate for hosts signed by the intermediate, valid until notAfter.
// rsaKey selects an RSA key (needed for static RSA and RSA suites).
func (p *pki) leaf(t *testing.T, hosts []string, notAfter time.Time, rsaKey bool) (*x509.Certificate, any) {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: hosts[0]},
		NotBefore: time.Now().Add(-400 * day), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	if rsaKey {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		return mkCert(t, tmpl, p.inter, &k.PublicKey, p.interKey), k
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return mkCert(t, tmpl, p.inter, &k.PublicKey, p.interKey), k
}

// tlsServer starts an HTTPS server with cfg and the given chain; roots trusts p.root.
func tlsServer(t *testing.T, p *pki, cfg *tls.Config, chain []*x509.Certificate, key any) *url.URL {
	t.Helper()
	var raw [][]byte
	for _, c := range chain {
		raw = append(raw, c.Raw)
	}
	cfg.Certificates = []tls.Certificate{{Certificate: raw, PrivateKey: key, Leaf: chain[0]}}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	srv.TLS = cfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused probes are expected
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(p.root)
	od, or := remoteDelay, remoteRoots
	remoteDelay, remoteRoots = 0, pool
	t.Cleanup(func() { remoteDelay, remoteRoots, remoteSkipVerify = od, or, false })
	u, _ := url.Parse(srv.URL)
	return u
}

func runTLS(t *testing.T, u *url.URL) []string {
	t.Helper()
	fs, err := RemoteTLS.Run(Target{URL: u})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, id := range aclIDs(fs) {
		if id != "REMOTE-TLS-012/info" {
			got = append(got, id)
		}
	}
	return got
}

func TestRemoteTLSChain(t *testing.T) {
	p := newPKI(t)
	host := []string{"127.0.0.1"}
	good, goodKey := p.leaf(t, host, time.Now().Add(365*day), false)
	expired, expKey := p.leaf(t, host, time.Now().Add(-day), false)
	soon, soonKey := p.leaf(t, host, time.Now().Add(10*day), false)
	other, otherKey := p.leaf(t, []string{"other.example.org"}, time.Now().Add(365*day), false)
	selfKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	selfT := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "self"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-day), NotAfter: time.Now().Add(365 * day)}
	self := mkCert(t, selfT, selfT, &selfKey.PublicKey, selfKey)
	modern := func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	}

	for name, tc := range map[string]struct {
		chain []*x509.Certificate
		key   any
		want  []string
		skip  bool
	}{
		"valid chain":          {[]*x509.Certificate{good, p.inter}, goodKey, nil, false},
		"expired":              {[]*x509.Certificate{expired, p.inter}, expKey, []string{"REMOTE-TLS-001/high"}, true},
		"expiring soon":        {[]*x509.Certificate{soon, p.inter}, soonKey, []string{"REMOTE-TLS-002/medium"}, false},
		"host name mismatch":   {[]*x509.Certificate{other, p.inter}, otherKey, []string{"REMOTE-TLS-001/high"}, true},
		"self-signed":          {[]*x509.Certificate{self}, selfKey, []string{"REMOTE-TLS-001/high"}, true},
		"missing intermediate": {[]*x509.Certificate{good}, goodKey, []string{"REMOTE-TLS-003/high"}, true},
		"root sent":            {[]*x509.Certificate{good, p.inter, p.root}, goodKey, []string{"REMOTE-TLS-004/low"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			u := tlsServer(t, p, modern(), tc.chain, tc.key)
			if got := runTLS(t, u); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if remoteSkipVerify != tc.skip {
				t.Errorf("remoteSkipVerify = %v, want %v", remoteSkipVerify, tc.skip)
			}
		})
	}
}

func TestRemoteTLSProtocolsAndSuites(t *testing.T) {
	p := newPKI(t)
	host := []string{"127.0.0.1"}
	rsaLeaf, rsaKey := p.leaf(t, host, time.Now().Add(365*day), true)
	only := func(min, max uint16, suites ...uint16) *tls.Config {
		return &tls.Config{MinVersion: min, MaxVersion: max, CipherSuites: suites}
	}
	gcm := tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	for name, tc := range map[string]struct {
		cfg  *tls.Config
		want []string
	}{
		"modern":       {&tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{gcm, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}}, nil},
		"TLS 1.0":      {only(tls.VersionTLS10, tls.VersionTLS13, gcm, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA), []string{"REMOTE-TLS-005/high", "REMOTE-TLS-005/high", "REMOTE-TLS-009/info"}},
		"no TLS 1.3":   {only(tls.VersionTLS12, tls.VersionTLS12, gcm), []string{"REMOTE-TLS-006/info"}},
		"AES-256 only": {only(tls.VersionTLS12, tls.VersionTLS13, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384), []string{"REMOTE-TLS-007/low"}},
		"static RSA":   {only(tls.VersionTLS12, tls.VersionTLS13, gcm, tls.TLS_RSA_WITH_AES_128_GCM_SHA256), []string{"REMOTE-TLS-008/info"}},
		"RC4":          {only(tls.VersionTLS12, tls.VersionTLS13, gcm, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA), []string{"REMOTE-TLS-010/high"}},
		"3DES":         {only(tls.VersionTLS12, tls.VersionTLS13, gcm, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA), []string{"REMOTE-TLS-011/medium"}},
	} {
		t.Run(name, func(t *testing.T) {
			u := tlsServer(t, p, tc.cfg, []*x509.Certificate{rsaLeaf, p.inter}, rsaKey)
			if got := runTLS(t, u); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRemoteTLSAlwaysListsUntested(t *testing.T) {
	p := newPKI(t)
	leaf, key := p.leaf(t, []string{"127.0.0.1"}, time.Now().Add(365*day), false)
	u := tlsServer(t, p, &tls.Config{}, []*x509.Certificate{leaf, p.inter}, key)
	fs, _ := RemoteTLS.Run(Target{URL: u})
	n := 0
	for _, f := range fs {
		if f.CheckID == "REMOTE-TLS-012" {
			n++
			if !strings.Contains(f.Detail, "SSLv3") || !strings.Contains(f.Detail, "DHE") {
				t.Errorf("detail %q", f.Detail)
			}
		}
	}
	if n != 1 {
		t.Errorf("want exactly one REMOTE-TLS-012, got %d", n)
	}
}

// Guard: if Go's TLS client stops offering TLS 1.0 or RC4, the probes would pass silently.
func TestGoStillOffersLegacyTLS(t *testing.T) {
	p := newPKI(t)
	leaf, key := p.leaf(t, []string{"127.0.0.1"}, time.Now().Add(365*day), true)
	u := tlsServer(t, p, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: allSuites()}, []*x509.Certificate{leaf, p.inter}, key)
	if _, err := remoteHandshake(u, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: allSuites()}); err != nil {
		t.Errorf("TLS 1.0 handshake failed; Go may have dropped client support: %v", err)
	}
	u = tlsServer(t, p, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA}}, []*x509.Certificate{leaf, p.inter}, key)
	if _, err := remoteHandshake(u, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: suiteGroup(func(n string) bool { return strings.Contains(n, "RC4") })}); err != nil {
		t.Errorf("RC4 handshake failed; Go may have dropped client support: %v", err)
	}
}

func TestRemoteTLSClosedPort(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	u, _ := url.Parse("https://" + addr)
	if _, err := RemoteTLS.Run(Target{URL: u}); err == nil || !strings.Contains(err.Error(), addr) {
		t.Errorf("want error naming %s, got %v", addr, err)
	}
}

func TestHandshakeAndGetShareSpacing(t *testing.T) {
	u, _ := fakeIdP(t, hardened())
	remoteDelay = 50 * time.Millisecond
	start := time.Now()
	if _, err := remoteHandshake(u, &tls.Config{}); err != nil {
		t.Fatal(err)
	}
	if _, err := remoteGet(u, "/idp/"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 50*time.Millisecond {
		t.Errorf("handshake and GET took %v, want at least the delay", d)
	}
}
