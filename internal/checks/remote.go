package checks

import (
	"fmt"
	"io"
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

// remoteGet sends one GET to base+path, at least remoteDelay after the previous request.
func remoteGet(u *url.URL, path string) (*remoteResp, error) {
	full := remoteBase(u) + path
	remoteMu.Lock()
	defer remoteMu.Unlock()
	if wait := remoteDelay - time.Since(remoteLast); wait > 0 {
		time.Sleep(wait)
	}
	defer func() { remoteLast = time.Now() }()

	req, err := http.NewRequest(http.MethodGet, full, nil)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", full, err)
	}
	req.Header.Set("User-Agent", "shibbocheck")
	resp, err := remoteClient.Do(req)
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
