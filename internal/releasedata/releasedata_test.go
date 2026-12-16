package releasedata

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEmbedded checks the snapshot's structure, not specific versions, so that
// refreshed data (weekly workflow) does not break the build.
func TestEmbedded(t *testing.T) {
	d := Embedded()
	if d.Source != "embedded" || d.Fetched.IsZero() {
		t.Fatalf("source %q, fetched %v", d.Source, d.Fetched)
	}
	cur := d.IdPCurrent()
	if v, ok := ParseVersion(cur); !ok || v[0] < 5 || d.IdPSupport(cur) != "Current" {
		t.Errorf("IdPCurrent = %q (support %q), want a Current v5+ version", cur, d.IdPSupport(cur))
	}
	const oidc = "net.shibboleth.idp.plugin.oidc.op"
	pc := d.PluginCurrent(oidc)
	if pc == "" || d.PluginSupport(oidc, pc) != "Current" {
		t.Errorf("OIDC OP current = %q (support %q)", pc, d.PluginSupport(oidc, pc))
	}
	if lo, hi := d.PluginRange(oidc, pc); lo == "" || hi == "" {
		t.Errorf("OIDC OP %s has no IdP range", pc)
	}
}

func TestVersions(t *testing.T) {
	for in, ok := range map[string]bool{"5.3.0": true, "5.3.0-SNAPSHOT": true, "5": true, "5.x": false, "": false, "a.b": false} {
		if _, got := ParseVersion(in); got != ok {
			t.Errorf("ParseVersion(%q) ok = %v, want %v", in, got, ok)
		}
	}
	v := func(s string) []int { p, _ := ParseVersion(s); return p }
	for _, tc := range []struct {
		a, b string
		want int
	}{{"5.2.3", "5.3.0", -1}, {"5.3", "5.3.0", 0}, {"5.10.0", "5.9.9", 1}, {"5.3.0-SNAPSHOT", "5.3.0", 0}} {
		if got := Compare(v(tc.a), v(tc.b)); got != tc.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func serve(t *testing.T, h http.HandlerFunc) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	old := BaseURL
	BaseURL = srv.URL + "/plugins/"
	t.Cleanup(func() { BaseURL = old })
	return srv.Client()
}

func TestFetch(t *testing.T) {
	good := map[string]string{
		"/plugins/" + IdPFile:     "net.shibboleth.idp.versions = 5.3.0\nnet.shibboleth.idp.supportLevel.5.3.0 = Current\n",
		"/plugins/" + PluginsFile: "x.versions = 1.0.0\n",
	}
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		wantErr string
	}{
		"success":  {func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(good[r.URL.Path])) }, ""},
		"HTTP 500": {func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }, "HTTP 500"},
		"oversized": {func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(strings.Repeat("#", maxSize+10)))
		}, "larger than"},
		"invalid content": {func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>oops</html>")) }, "net.shibboleth.idp.versions"},
		"redirect to http": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://example.org/x", http.StatusFound)
		}, "non-HTTPS"},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Fetch(serve(t, tc.handler))
			if tc.wantErr == "" {
				if err != nil || d.IdPCurrent() != "5.3.0" || d.Source == "embedded" {
					t.Fatalf("got %v, %v", d, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestFetchRefusesPlainHTTPBase(t *testing.T) {
	old := BaseURL
	BaseURL = "http://shibboleth.net/downloads/identity-provider/plugins/"
	defer func() { BaseURL = old }()
	if _, err := Fetch(nil); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Errorf("got %v", err)
	}
}

// Regenerate must leave the files untouched when the download fails,
// and write all three files when it succeeds.
func TestRegenerate(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{IdPFile, PluginsFile, "fetched.txt"} {
		os.WriteFile(filepath.Join(dir, n), []byte("old"), 0o644)
	}
	serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	if err := Regenerate(dir); err == nil {
		t.Fatal("want error")
	}
	for _, n := range []string{IdPFile, PluginsFile, "fetched.txt"} {
		if b, _ := os.ReadFile(filepath.Join(dir, n)); string(b) != "old" {
			t.Errorf("%s changed on failure: %q", n, b)
		}
	}
}
