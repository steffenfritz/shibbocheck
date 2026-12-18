package checks

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

// testRelease is a fixed data set in Shibboleth's format.
func testRelease(t *testing.T) *releasedata.Data {
	t.Helper()
	d, err := releasedata.Parse(releasedata.Raw{
		IdP: []byte(`net.shibboleth.idp.versions = 4.3.3 5.0.0 5.2.3 5.3.0
net.shibboleth.idp.supportLevel.4.3.3 = OutOfDate
net.shibboleth.idp.supportLevel.5.2.3 = OutOfDate
net.shibboleth.idp.supportLevel.5.3.0 = Current
`),
		Tomcat: []byte(`[{"cycle":"10.1","eol":false,"latest":"10.1.63"}]`),
		Jetty:  []byte(`[{"cycle":"12.1","eol":false,"latest":"12.1.16"}]`),
		Plugins: []byte(`net.shibboleth.idp.plugin.oidc.op.versions = 4.2.0 4.3.3 4.4.0
net.shibboleth.idp.plugin.oidc.op.idpVersionMin.4.2.0 = 5.0.0
net.shibboleth.idp.plugin.oidc.op.idpVersionMax.4.2.0 = 6.0.0
net.shibboleth.idp.plugin.oidc.op.supportLevel.4.2.0 = OutOfDate
net.shibboleth.idp.plugin.oidc.op.idpVersionMin.4.3.3 = 5.0.0
net.shibboleth.idp.plugin.oidc.op.idpVersionMax.4.3.3 = 6.0.0
net.shibboleth.idp.plugin.oidc.op.supportLevel.4.3.3 = Secadv
net.shibboleth.idp.plugin.oidc.op.idpVersionMin.4.4.0 = 5.0.0
net.shibboleth.idp.plugin.oidc.op.idpVersionMax.4.4.0 = 6.0.0
net.shibboleth.idp.plugin.oidc.op.supportLevel.4.4.0 = Current
net.shibboleth.idp.plugin.jetty.versions = 1.0.1
net.shibboleth.idp.plugin.jetty.idpVersionMin.1.0.1 = 5.1.0
net.shibboleth.idp.plugin.jetty.idpVersionMax.1.0.1 = 6.0.0
net.shibboleth.idp.plugin.jetty.supportLevel.1.0.1 = Current
`),
	})
	if err != nil {
		t.Fatal(err)
	}
	d.Source, d.Fetched = "https://test/", time.Now()
	return d
}

func idpHomeVersion(t *testing.T, version string) string {
	t.Helper()
	home := testidp.Home(t, "")
	os.Remove(filepath.Join(home, "dist", "idp.installed.version"))
	if version != "" {
		testidp.Write(t, home, "dist/idp.installed.version", []byte("idp.installed.version = "+version+"\n"), 0o644)
	}
	return home
}

func TestIdPVersionRules(t *testing.T) {
	for version, want := range map[string]map[string]finding.Severity{
		"4.3.3": {"LOCAL-VER-001": finding.Critical},
		"5.2.3": {"LOCAL-VER-002": finding.High},
		"5.3.0": {},
		"5.9.0": {"LOCAL-VER-003": finding.Info},
	} {
		t.Run(version, func(t *testing.T) {
			fs, err := Versions.Run(Target{IdPHome: idpHomeVersion(t, version), Release: testRelease(t)})
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]finding.Severity{}
			for _, f := range fs {
				got[f.CheckID] = f.Severity
			}
			if len(got) != len(want) {
				t.Fatalf("got %+v, want %v", fs, want)
			}
			for id, sev := range want {
				if got[id] != sev {
					t.Errorf("%s: got %v, want %v", id, got[id], sev)
				}
			}
			if version == "5.2.3" && !strings.Contains(fs[0].Detail, "5.3.0") {
				t.Errorf("detail should name 5.3.0: %s", fs[0].Detail)
			}
		})
	}
}

func TestIdPVersionSources(t *testing.T) {
	home := idpHomeVersion(t, "")
	if _, err := Versions.Run(Target{IdPHome: home, Release: testRelease(t)}); err == nil ||
		!strings.Contains(err.Error(), "idp.installed.version") || !strings.Contains(err.Error(), "idp-core-") {
		t.Errorf("want error naming both sources, got %v", err)
	}
	testidp.Write(t, home, "dist/webapp/WEB-INF/lib/idp-core-5.3.0.jar", []byte("jar"), 0o644)
	if v, err := installedIdPVersion(home); err != nil || v != "5.3.0" {
		t.Errorf("jar fallback: got %q, %v", v, err)
	}
}

func TestReleaseDataAge(t *testing.T) {
	old := releasedata.Embedded()
	old.Fetched = time.Now().Add(-45 * day)
	fresh := testRelease(t)
	fresh.Fetched = time.Now().Add(-45 * day) // downloaded data never triggers the age rule
	for name, tc := range map[string]struct {
		data *releasedata.Data
		want int
	}{"old embedded": {old, 1}, "downloaded": {fresh, 0}} {
		fs, err := Versions.Run(Target{IdPHome: idpHomeVersion(t, "5.3.0"), Release: tc.data})
		if err != nil {
			t.Fatal(err)
		}
		if got := severities(fs, "LOCAL-VER-004"); len(got) != tc.want {
			t.Errorf("%s: LOCAL-VER-004 got %v, want %d", name, got, tc.want)
		}
	}
}

// writeJar creates a plugin-like jar in dist/plugin-webapp/WEB-INF/lib.
func writeJar(t *testing.T, home, name string, entries map[string]string) {
	t.Helper()
	dir := filepath.Join(home, "dist", "plugin-webapp", "WEB-INF", "lib")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for n, content := range entries {
		w, _ := zw.Create(n)
		w.Write([]byte(content))
	}
	zw.Close()
	f.Close()
}

func pluginJar(id, propsVersion, manifestVersion string) map[string]string {
	m := map[string]string{"net/shibboleth/x/plugin.properties": "plugin.id = " + id + "\nplugin.version = " + propsVersion + "\n"}
	if manifestVersion != "" {
		m["META-INF/MANIFEST.MF"] = "Manifest-Version: 1.0\r\nImplementation-Version: " + manifestVersion + "\r\n"
	}
	return m
}

func TestPluginRules(t *testing.T) {
	const oidc = "net.shibboleth.idp.plugin.oidc.op"
	for name, tc := range map[string]struct {
		idp, id, version string
		want             string
		sev              finding.Severity
	}{
		"Secadv":        {"5.3.0", oidc, "4.3.3", "LOCAL-PLUG-001", finding.High},
		"OutOfDate":     {"5.3.0", oidc, "4.2.0", "LOCAL-PLUG-002", finding.Low},
		"IdP too old":   {"5.0.0", "net.shibboleth.idp.plugin.jetty", "1.0.1", "LOCAL-PLUG-003", finding.Medium},
		"third party":   {"5.3.0", "org.example.myplugin", "1.0", "LOCAL-PLUG-004", finding.Info},
		"current is ok": {"5.3.0", oidc, "4.4.0", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			home := idpHomeVersion(t, tc.idp)
			writeJar(t, home, "plugin.jar", pluginJar(tc.id, "0.0.1", tc.version))
			writeJar(t, home, "dependency.jar", map[string]string{"META-INF/MANIFEST.MF": "Implementation-Version: 9.9\n"})
			fs, err := Plugins.Run(Target{IdPHome: home, Release: testRelease(t)})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(fs) != 0 {
					t.Errorf("want no findings, got %+v", fs)
				}
				return
			}
			if len(fs) != 1 || fs[0].CheckID != tc.want || fs[0].Severity != tc.sev {
				t.Errorf("want one %s %v, got %+v", tc.want, tc.sev, fs)
			}
		})
	}
}

func TestPluginManifestVersionWins(t *testing.T) {
	home := idpHomeVersion(t, "5.3.0")
	writeJar(t, home, "totp.jar", pluginJar("net.shibboleth.idp.plugin.authn.totp", "2.3.0", "2.3.2"))
	ps, err := installedPlugins(home)
	if err != nil || len(ps) != 1 || ps[0].version != "2.3.2" {
		t.Errorf("got %+v, %v", ps, err)
	}
	writeJar(t, home, "totp.jar", pluginJar("net.shibboleth.idp.plugin.authn.totp", "2.3.0", ""))
	if ps, _ := installedPlugins(home); len(ps) != 1 || ps[0].version != "2.3.0" {
		t.Errorf("fallback to plugin.version: got %+v", ps)
	}
}

func TestNoPluginDirectory(t *testing.T) {
	fs, err := Plugins.Run(Target{IdPHome: idpHomeVersion(t, "5.3.0"), Release: testRelease(t)})
	if err != nil || len(fs) != 0 {
		t.Errorf("got %+v, %v", fs, err)
	}
}
