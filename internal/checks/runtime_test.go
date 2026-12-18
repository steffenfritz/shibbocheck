package checks

import (
	"archive/zip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

var rtData = &releasedata.Data{EOL: map[string][]releasedata.Cycle{
	"tomcat": {{Name: "11.0", Latest: "11.0.30"}, {Name: "10.1", Latest: "10.1.63"}, {Name: "9.0", EOL: "2027-03-31", Latest: "9.0.125"}},
	"jetty":  {{Name: "12.1", Latest: "12.1.16"}, {Name: "12.0", Latest: "12.0.42"}, {Name: "11", EOL: "2025-01-01", Latest: "11.0.26"}},
}}

func fixedNow(t *testing.T, day string) {
	t.Helper()
	d, _ := time.Parse("2006-01-02", day)
	old := now
	now = func() time.Time { return d }
	t.Cleanup(func() { now = old })
}

func noSearch(t *testing.T) {
	t.Helper()
	oj, oc := javaCandidates, containerCandidates
	javaCandidates, containerCandidates = func() []string { return nil }, func() []string { return nil }
	t.Cleanup(func() { javaCandidates, containerCandidates = oj, oc })
}

// fakeJDK writes a JDK directory with a release file.
func fakeJDK(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "release"), []byte("IMPLEMENTOR=\"Debian\"\nJAVA_VERSION=\""+version+"\"\n"), 0o644)
	return dir
}

// fakeTomcat writes dir/lib/catalina.jar with ServerInfo.properties.
func fakeTomcat(t *testing.T, dir, serverNumber string) string {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, "lib"), 0o755)
	f, err := os.Create(filepath.Join(dir, "lib", "catalina.jar"))
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	w, _ := z.Create("org/apache/catalina/util/ServerInfo.properties")
	w.Write([]byte("server.info=Apache Tomcat/" + serverNumber + "\nserver.number=" + serverNumber + "\n"))
	z.Close()
	f.Close()
	return dir
}

func fakeJetty(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lib"), 0o755)
	os.WriteFile(filepath.Join(dir, "lib", "jetty-server-"+version+".jar"), nil, 0o644)
	return dir
}

func runRT(t *testing.T, idpVersion, javaHome, containerHome string) []finding.Finding {
	t.Helper()
	noSearch(t)
	home := testidp.Home(t, "")
	testidp.Write(t, home, "dist/idp.installed.version", []byte("idp.installed.version = "+idpVersion+"\n"), 0o644)
	fs, err := Runtime.Run(Target{IdPHome: home, JavaHome: javaHome, ContainerHome: containerHome, Release: rtData})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestRuntimeJava(t *testing.T) {
	jetty := fakeJetty(t, "12.1.16")
	for v, want := range map[string][]string{
		"11.0.20":   {"LOCAL-RT-001/high"},
		"1.8.0_392": {"LOCAL-RT-001/high"},
		"24.0.1":    {"LOCAL-RT-002/medium"},
		"21.0.5":    nil,
		"17.0.13":   nil,
		"25":        nil,
	} {
		t.Run(v, func(t *testing.T) {
			if got := aclIDs(runRT(t, "5.3.0", fakeJDK(t, v), jetty)); !reflect.DeepEqual(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func TestRuntimeContainer(t *testing.T) {
	fixedNow(t, "2027-04-01")
	java := fakeJDK(t, "21.0.5")
	for name, tc := range map[string]struct {
		idp, home string
		want      []string
	}{
		"Tomcat 9 after EOL":    {"5.1.0", fakeTomcat(t, t.TempDir(), "9.0.125.0"), []string{"LOCAL-RT-003/high"}},
		"Jetty 11":              {"5.1.0", fakeJetty(t, "11.0.26"), []string{"LOCAL-RT-003/high"}},
		"DFN Tomcat after 5.2+": {"5.3.0", fakeTomcat(t, t.TempDir(), "10.1.34.0"), []string{"LOCAL-RT-004/medium", "LOCAL-RT-005/low"}},
		"Jetty 12.1 latest":     {"5.3.0", fakeJetty(t, "12.1.16"), nil},
		"Jetty 12.0 on 5.3":     {"5.3.0", fakeJetty(t, "12.0.42"), []string{"LOCAL-RT-004/medium"}},
		"Tomcat 11 on 5.1":      {"5.1.0", fakeTomcat(t, t.TempDir(), "11.0.30.0"), []string{"LOCAL-RT-004/medium"}},
		"Tomcat 11 on 5.3":      {"5.3.0", fakeTomcat(t, t.TempDir(), "11.0.30.0"), nil},
		"unknown cycle":         {"5.3.0", fakeTomcat(t, t.TempDir(), "12.0.1.0"), []string{"LOCAL-RT-007/info"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := aclIDs(runRT(t, tc.idp, java, tc.home)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRuntimeBeforeEOL(t *testing.T) {
	fixedNow(t, "2027-03-30")
	if got := aclIDs(runRT(t, "5.1.0", fakeJDK(t, "17.0.13"), fakeTomcat(t, t.TempDir(), "9.0.125.0"))); got != nil {
		t.Errorf("Tomcat 9 before its EOL: got %v", got)
	}
}

func TestRuntimeDetails(t *testing.T) {
	fs := runRT(t, "5.3.0", fakeJDK(t, "21.0.5"), fakeTomcat(t, t.TempDir(), "10.1.34.0"))
	var patch string
	for _, f := range fs {
		if f.CheckID == "LOCAL-RT-005" {
			patch = f.Title
		}
	}
	if !strings.Contains(patch, "10.1.34") || !strings.Contains(patch, "10.1.63") {
		t.Errorf("patch finding should name both versions, got %q", patch)
	}
}

func TestRuntimeNotFound(t *testing.T) {
	fs := runRT(t, "5.3.0", "", "")
	if got := aclIDs(fs); !reflect.DeepEqual(got, []string{"LOCAL-RT-007/info", "LOCAL-RT-007/info"}) {
		t.Fatalf("got %v", got)
	}
	if !strings.Contains(fs[0].Detail, "--java-home") || !strings.Contains(fs[1].Detail, "--container-home") {
		t.Errorf("details should name the flags: %+v", fs)
	}
}

func TestRuntimeSearch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no auto-detection on Windows")
	}
	jdk := fakeJDK(t, "17.0.13")
	bin := filepath.Join(jdk, "bin", "java")
	os.MkdirAll(filepath.Dir(bin), 0o755)
	os.WriteFile(bin, nil, 0o755)
	link := filepath.Join(t.TempDir(), "java")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	tomcat := fakeTomcat(t, t.TempDir(), "10.1.63.0")

	oj, oc := javaCandidates, containerCandidates
	t.Cleanup(func() { javaCandidates, containerCandidates = oj, oc })
	javaCandidates = func() []string {
		resolved, _ := filepath.EvalSymlinks(link)
		return []string{"", filepath.Join(t.TempDir(), "nope"), filepath.Dir(filepath.Dir(resolved))}
	}
	containerCandidates = func() []string { return []string{"", t.TempDir(), tomcat} }

	home := testidp.Home(t, "") // IdP 5.3.0 on Tomcat 10.1 → only LOCAL-RT-004
	fs, _ := Runtime.Run(Target{IdPHome: home, Release: rtData})
	if got := aclIDs(fs); !reflect.DeepEqual(got, []string{"LOCAL-RT-004/medium"}) {
		t.Errorf("got %v", got)
	}
}

func TestRuntimePackaged(t *testing.T) {
	fs := containerRules(Target{IdPHome: testidp.Home(t, ""), Release: rtData}, "/usr/share/tomcat10", "tomcat", "10.1.63")
	if got := aclIDs(fs); !reflect.DeepEqual(got, []string{"LOCAL-RT-004/medium", "LOCAL-RT-006/info"}) {
		t.Errorf("got %v", got)
	}
}
