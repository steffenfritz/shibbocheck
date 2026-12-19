package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/checks"
	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

func runArgs(args ...string) (code int, stdout, stderr string) {
	var o, e strings.Builder
	code = run(args, &o, &e)
	return code, o.String(), e.String()
}

// withChecks swaps the registered checks for the duration of a test.
func withChecks(t *testing.T, local, remote []checks.Check) {
	oldL, oldR := checks.Local, checks.Remote
	checks.Local, checks.Remote = local, remote
	t.Cleanup(func() { checks.Local, checks.Remote = oldL, oldR })
}

func fixed(sev ...finding.Severity) checks.Check {
	return checks.Check{ID: "FAKE", Run: func(checks.Target) ([]finding.Finding, error) {
		var fs []finding.Finding
		for _, s := range sev {
			fs = append(fs, finding.Finding{CheckID: "FAKE", Mode: "local", Severity: s, Target: "t", Title: "x"})
		}
		return fs, nil
	}}
}

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	os.WriteFile(file, nil, 0o600)

	for name, args := range map[string][]string{
		"no args":            {},
		"unknown subcommand": {"scan"},
		"unknown flag":       {"local", "--idp-home", dir, "--bogus"},
		"positional arg":     {"local", "--idp-home", dir, "extra"},
		"local missing home": {"local"},
		"local not existing": {"local", "--idp-home", filepath.Join(dir, "nope")},
		"local not a dir":    {"local", "--idp-home", file},
		"old update flag":    {"local", "--idp-home", dir, "--update"},
		"java home missing":  {"local", "--idp-home", dir, "--java-home", filepath.Join(dir, "nope")},
		"container not dir":  {"local", "--idp-home", dir, "--container-home", file},
		"remote missing url": {"remote"},
		"remote http":        {"remote", "--url", "http://idp.example.org"},
		"remote no host":     {"remote", "--url", "https://"},
		"remote unparsable":  {"remote", "--url", "https://%zz"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runArgs(args...)
			if code != 2 {
				t.Errorf("exit code %d, want 2", code)
			}
			if !strings.Contains(stderr, "Usage:") {
				t.Errorf("no usage on stderr: %q", stderr)
			}
		})
	}
}

func TestHelpShowsLicense(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help"}, {"local", "-h"}} {
		code, stdout, _ := runArgs(args...)
		if code != 0 || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "AGPL-3.0-or-later") {
			t.Errorf("%v: code %d, want usage with license notice on stdout: %q", args, code, stdout)
		}
	}
	if _, _, stderr := runArgs("scan"); strings.Contains(stderr, "AGPL") {
		t.Errorf("error output should keep the short usage: %q", stderr)
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version"} {
		code, stdout, _ := runArgs(arg)
		if code != 0 || stdout != "shibbocheck (devel)\n" {
			t.Errorf("%s: code %d, stdout %q", arg, code, stdout)
		}
	}
}

func TestValidRunsWithoutChecks(t *testing.T) {
	withChecks(t, nil, nil)
	for _, args := range [][]string{
		{"local", "--idp-home", t.TempDir()},
		{"remote", "--url", "https://idp.example.org"},
	} {
		code, stdout, _ := runArgs(args...)
		if code != 0 || !strings.Contains(stdout, "No checks were run") {
			t.Errorf("%v: code %d, stdout %q", args, code, stdout)
		}
	}
}

func TestExitCodes(t *testing.T) {
	home := t.TempDir()
	for name, tc := range map[string]struct {
		cs   []checks.Check
		want int
	}{
		"no findings": {[]checks.Check{fixed()}, 0},
		"only info":   {[]checks.Check{fixed(finding.Info)}, 0},
		"low":         {[]checks.Check{fixed(finding.Info, finding.Low)}, 1},
		"check error wins": {[]checks.Check{fixed(finding.High), {ID: "BROKEN", Run: func(checks.Target) ([]finding.Finding, error) {
			return nil, errors.New("boom")
		}}}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			withChecks(t, tc.cs, nil)
			code, stdout, stderr := runArgs("local", "--idp-home", home)
			if code != tc.want {
				t.Errorf("exit code %d, want %d\nstdout: %s\nstderr: %s", code, tc.want, stdout, stderr)
			}
			if tc.want == 2 && (!strings.Contains(stderr, "BROKEN") || !strings.Contains(stdout, "[HIGH]")) {
				t.Errorf("want error on stderr and other findings reported\nstdout: %s\nstderr: %s", stdout, stderr)
			}
		})
	}
}

func TestTSVExport(t *testing.T) {
	withChecks(t, []checks.Check{fixed(finding.Info, finding.Medium)}, nil)
	dir := t.TempDir()
	out := filepath.Join(dir, "out.tsv")
	os.WriteFile(out, []byte("old content\n"), 0o600)

	code, _, stderr := runArgs("local", "--idp-home", dir, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, stderr %s", code, stderr)
	}
	data, _ := os.ReadFile(out)
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "check_id\t") {
		t.Errorf("want header + 2 rows (overwritten), got:\n%s", data)
	}
}

func TestTSVWriteFailure(t *testing.T) {
	withChecks(t, []checks.Check{fixed()}, nil)
	dir := t.TempDir()
	code, _, stderr := runArgs("local", "--idp-home", dir, "--tsv", filepath.Join(dir, "missing", "out.tsv"))
	if code != 2 || !strings.Contains(stderr, "TSV") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}
}

func TestLocalWithRealChecks(t *testing.T) {
	home := testidp.Home(t, "")
	testidp.DefaultPair(t, home)
	expired := testidp.CertPEM(t, testidp.CertOpts{Key: testidp.RSA3072(),
		NotBefore: time.Now().Add(-400 * 24 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)})
	testidp.Write(t, home, "credentials/idp-encryption.crt", expired, 0o644)
	out := filepath.Join(t.TempDir(), "out.tsv")

	code, stdout, stderr := runArgs("local", "--idp-home", home, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "LOCAL-CERT-002\tlocal\tcritical") {
		t.Errorf("TSV lacks the expired-certificate finding:\n%s", data)
	}
}

func TestLocalDebugLogging(t *testing.T) {
	home := testidp.Home(t, "idp.loglevel.messages = DEBUG\nidp.encryption.config = shibboleth.EncryptionConfiguration.GCM\n")
	testidp.DefaultPair(t, home)
	out := filepath.Join(t.TempDir(), "out.tsv")

	code, stdout, stderr := runArgs("local", "--idp-home", home, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "LOCAL-LOG-001\tlocal\thigh") {
		t.Errorf("TSV lacks LOCAL-LOG-001:\n%s", data)
	}
}

func TestLocalUnsignedMetadata(t *testing.T) {
	home := testidp.Home(t, "idp.encryption.config = shibboleth.EncryptionConfiguration.GCM\nidp.loghistory = 7\n")
	testidp.DefaultPair(t, home)
	testidp.Write(t, home, "conf/metadata-providers.xml", []byte(`<MetadataProvider id="ShibbolethMetadata" xsi:type="ChainingMetadataProvider"
    xmlns="urn:mace:shibboleth:2.0:metadata" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <MetadataProvider id="dfn_aai" xsi:type="FileBackedHTTPMetadataProvider"
      backingFile="%{idp.home}/metadata/dfn-aai-sp-metadata.xml"
      metadataURL="http://www.aai.dfn.de/metadata/dfn-aai-sp-metadata.xml"/>
</MetadataProvider>`), 0o644)
	out := filepath.Join(t.TempDir(), "out.tsv")

	code, stdout, stderr := runArgs("local", "--idp-home", home, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "LOCAL-META-001\tlocal\thigh") {
		t.Errorf("TSV lacks LOCAL-META-001:\n%s", data)
	}
}

func TestReleaseProvenanceAndUpdateFallback(t *testing.T) {
	withChecks(t, nil, nil)
	home := testidp.Home(t, "")

	code, _, stderr := runArgs("local", "--idp-home", home)
	if code != 0 || !strings.Contains(stderr, "release data: embedded, fetched ") {
		t.Errorf("code %d, stderr %q", code, stderr)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	oldURL, oldClient := releasedata.BaseURL, releaseClient
	releasedata.BaseURL, releaseClient = srv.URL+"/", srv.Client()
	defer func() { releasedata.BaseURL, releaseClient = oldURL, oldClient }()

	code, _, stderr = runArgs("local", "--idp-home", home, "--fetch-data")
	if code != 0 {
		t.Errorf("a failed --fetch-data must not change the exit code, got %d", code)
	}
	if !strings.Contains(stderr, "warning: --fetch-data failed") || !strings.Contains(stderr, "release data: embedded") {
		t.Errorf("want fallback warning and embedded provenance, got %q", stderr)
	}
}

func TestUpdateSucceeds(t *testing.T) {
	withChecks(t, nil, nil)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, releasedata.IdPFile):
			w.Write([]byte("net.shibboleth.idp.versions = 5.3.0\n"))
		case strings.HasSuffix(r.URL.Path, ".json"):
			w.Write([]byte(`[{"cycle":"12.1","eol":false,"latest":"12.1.16"}]`))
		default:
			w.Write([]byte("x.versions = 1.0\n"))
		}
	}))
	defer srv.Close()
	oldURL, oldEOL, oldClient := releasedata.BaseURL, releasedata.EOLBaseURL, releaseClient
	releasedata.BaseURL, releasedata.EOLBaseURL, releaseClient = srv.URL+"/", srv.URL+"/eol/", srv.Client()
	defer func() { releasedata.BaseURL, releasedata.EOLBaseURL, releaseClient = oldURL, oldEOL, oldClient }()

	_, _, stderr := runArgs("local", "--idp-home", testidp.Home(t, ""), "--fetch-data")
	if !strings.Contains(stderr, "release data: "+srv.URL+"/ + "+srv.URL+"/eol/, fetched ") || strings.Contains(stderr, "warning") {
		t.Errorf("want downloaded provenance, got %q", stderr)
	}
}

func TestLocalOpenAdminEndpoints(t *testing.T) {
	home := testidp.Home(t, "idp.encryption.config = shibboleth.EncryptionConfiguration.GCM\nidp.loghistory = 7\n")
	testidp.DefaultPair(t, home)
	testidp.Write(t, home, "conf/access-control.xml", []byte(`<beans xmlns="http://www.springframework.org/schema/beans"
    xmlns:util="http://www.springframework.org/schema/util" xmlns:p="http://www.springframework.org/schema/p">
  <util:map id="shibboleth.AccessControlPolicies">
    <entry key="AccessByIPAddress">
      <bean parent="shibboleth.IPRangeAccessControl" p:allowedRanges="#{ {'0.0.0.0/0'} }"/>
    </entry>
  </util:map>
</beans>`), 0o644)
	out := filepath.Join(t.TempDir(), "out.tsv")

	code, stdout, stderr := runArgs("local", "--idp-home", home, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "LOCAL-ACL-001\tlocal\thigh") {
		t.Errorf("TSV lacks LOCAL-ACL-001:\n%s", data)
	}
}

func TestLocalPlainLDAP(t *testing.T) {
	home := testidp.Home(t, "idp.additionalProperties = /credentials/secrets.properties\n")
	testidp.DefaultPair(t, home)
	testidp.Write(t, home, "conf/ldap.properties", []byte("idp.authn.LDAP.ldapURL = ldap://ldap.example.org\nidp.authn.LDAP.useStartTLS = false\n"), 0o644)
	testidp.Write(t, home, "credentials/secrets.properties", []byte("idp.authn.LDAP.bindDNCredential = geheim007\n"), 0o600)
	out := filepath.Join(t.TempDir(), "out.tsv")

	code, stdout, stderr := runArgs("local", "--idp-home", home, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "LOCAL-LDAP-001\tlocal\thigh") {
		t.Errorf("TSV lacks LOCAL-LDAP-001:\n%s", data)
	}
	if strings.Contains(string(data)+stdout+stderr, "geheim007") {
		t.Error("bind password leaked into output")
	}
}

func TestLocalRuntimeFlags(t *testing.T) {
	home := testidp.Home(t, "")
	testidp.DefaultPair(t, home)
	java := t.TempDir()
	os.WriteFile(filepath.Join(java, "release"), []byte(`JAVA_VERSION="21.0.5"`+"\n"), 0o644)
	jetty := t.TempDir()
	testidp.Write(t, jetty, "lib/jetty-server-12.0.42.jar", nil, 0o644) // IdP 5.3.0 needs Jetty 12.1+
	out := filepath.Join(t.TempDir(), "out.tsv")

	code, stdout, stderr := runArgs("local", "--idp-home", home, "--java-home", java, "--container-home", jetty, "--tsv", out)
	if code != 1 {
		t.Fatalf("exit code %d, want 1\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "LOCAL-RT-004\tlocal\tmedium") || strings.Contains(string(data), "Java runtime not checked") {
		t.Errorf("TSV should contain LOCAL-RT-004 and an evaluated Java:\n%s", data)
	}
}

func TestRemoteUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	code, _, stderr := runArgs("remote", "--url", "https://"+addr)
	if code != 2 || !strings.Contains(stderr, "https://"+addr+"/idp/") {
		t.Errorf("code %d, stderr %q; want 2 and the URL", code, stderr)
	}
}
