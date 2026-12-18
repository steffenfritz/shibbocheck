package checks

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const remoteMaxBody = 1 << 20

// remoteClient and remoteDelay are variables so tests can use an httptest
// server and skip the spacing.
var (
	remoteClient = &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	remoteDelay = time.Second

	// remoteRoots validates server certificates; nil means the system pool.
	remoteRoots *x509.CertPool
	// remoteSkipVerify is set by REMOTE-TLS after it reported the server
	// certificate, so the credential-free GET checks can still run.
	// shortcut: package state, one run per process; upgrade if checks run concurrently.
	remoteSkipVerify bool

	remoteMu   sync.Mutex
	remoteLast time.Time
)

type remoteResp struct {
	url    string
	status int
	header http.Header
	body   []byte
}

// remoteBase is scheme://host[:port] of the --url; its path is ignored.
func remoteBase(u *url.URL) string { return u.Scheme + "://" + u.Host }

// remoteWait takes the request slot; the caller must call the returned func when done.
func remoteWait() func() {
	remoteMu.Lock()
	if wait := remoteDelay - time.Since(remoteLast); wait > 0 {
		time.Sleep(wait)
	}
	return func() { remoteLast = time.Now(); remoteMu.Unlock() }
}

// remoteGet sends one GET to base+path, at least remoteDelay after the previous request.
// hdr holds extra request headers as name, value pairs.
func remoteGet(u *url.URL, path string, hdr ...string) (*remoteResp, error) {
	full := remoteBase(u) + path
	defer remoteWait()()
	client := remoteClient
	if remoteSkipVerify {
		c := *remoteClient
		tr, _ := http.DefaultTransport.(*http.Transport)
		if t, ok := c.Transport.(*http.Transport); ok {
			tr = t
		}
		tr = tr.Clone()
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
		c.Transport = tr
		client = &c
	}

	req, err := http.NewRequest(http.MethodGet, full, nil)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", full, err)
	}
	req.Header.Set("User-Agent", "shibbocheck")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", full, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, remoteMaxBody))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", full, err)
	}
	return &remoteResp{url: full, status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// remoteHostPort is host:port of the --url, port 443 by default.
func remoteHostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), "443")
}

// remoteHandshake performs one TLS handshake with cfg and closes the connection.
// Verification is left to the caller (InsecureSkipVerify), which checks PeerCertificates.
func remoteHandshake(u *url.URL, cfg *tls.Config) (tls.ConnectionState, error) {
	defer remoteWait()()
	c := cfg.Clone()
	c.ServerName = u.Hostname()
	c.InsecureSkipVerify = true
	d := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", remoteHostPort(u), c)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}
