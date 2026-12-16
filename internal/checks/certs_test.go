package checks

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

// sameFileProps points encryption at the signing files, so a test needs one pair.
const sameFileProps = "idp.encryption.key = %{idp.home}/credentials/idp-signing.key\n" +
	"idp.encryption.cert = %{idp.home}/credentials/idp-signing.crt\n"

func pairHome(t *testing.T, cert, key []byte, extraProps string) string {
	t.Helper()
	home := testidp.Home(t, sameFileProps+extraProps)
	testidp.Write(t, home, "credentials/idp-signing.crt", cert, 0o644)
	testidp.Write(t, home, "credentials/idp-signing.key", key, 0o600)
	return home
}

func runCertsOn(t *testing.T, home string) []finding.Finding {
	t.Helper()
	fs, err := Certs.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func severities(fs []finding.Finding, id string) []finding.Severity {
	var s []finding.Severity
	for _, f := range fs {
		if f.CheckID == id {
			s = append(s, f.Severity)
		}
	}
	return s
}

func TestCertMissingFile(t *testing.T) {
	home := testidp.Home(t, "")
	testidp.DefaultPair(t, home)
	os.Remove(filepath.Join(home, "credentials", "idp-encryption.crt"))
	r := ids(runCertsOn(t, home))
	if len(r["LOCAL-CERT-001"]) != 1 || !strings.Contains(r["LOCAL-CERT-001"][0], "idp-encryption.crt") {
		t.Errorf("want one LOCAL-CERT-001 for idp-encryption.crt, got %v", r)
	}
}

func TestCertValidDefaultPair(t *testing.T) {
	home := testidp.Home(t, "")
	testidp.DefaultPair(t, home)
	for _, f := range runCertsOn(t, home) {
		if f.Severity > finding.Info {
			t.Errorf("unexpected finding on a valid pair: %+v", f)
		}
	}
}

func TestCertSharedFileReportedOnce(t *testing.T) {
	expired := testidp.CertPEM(t, testidp.CertOpts{Key: testidp.RSA3072(),
		NotBefore: time.Now().Add(-400 * day), NotAfter: time.Now().Add(-day)})
	home := pairHome(t, expired, testidp.KeyPEM(t, testidp.RSA3072()), "")
	fs := runCertsOn(t, home)
	if got := severities(fs, "LOCAL-CERT-002"); len(got) != 1 || got[0] != finding.Critical {
		t.Errorf("want exactly one critical LOCAL-CERT-002, got %v", got)
	}
	if r := ids(fs); !strings.Contains(r["LOCAL-CERT-002"][0], "signing cert, encryption cert") {
		t.Errorf("target should name both purposes: %v", r["LOCAL-CERT-002"])
	}
}

func TestCheckPEM(t *testing.T) {
	cert := testidp.CertPEM(t, testidp.CertOpts{Key: testidp.EC256()})
	block, _ := pem.Decode(cert)
	for name, tc := range map[string]struct {
		data      []byte
		wantTitle string
		wantBlock bool
	}{
		"clean":          {cert, "", true},
		"comment first":  {append([]byte("# my cert\n"), cert...), "First line must start with -----BEGIN", true},
		"CRLF":           {[]byte(strings.ReplaceAll(string(cert), "\n", "\r\n")), "Lines end with spaces", true},
		"trailing space": {[]byte(strings.Replace(string(cert), "\n", " \n", 1)), "Lines end with spaces", true},
		"DER":            {block.Bytes, "DER", false},
		"garbage":        {[]byte("hello"), "not PEM", false},
	} {
		t.Run(name, func(t *testing.T) {
			b, fs := checkPEM(tc.data, "x")
			if (b != nil) != tc.wantBlock {
				t.Errorf("block returned: %v, want %v", b != nil, tc.wantBlock)
			}
			if tc.wantTitle == "" {
				if len(fs) != 0 {
					t.Errorf("want no findings, got %+v", fs)
				}
				return
			}
			if len(fs) == 0 || !strings.Contains(fs[0].Title, tc.wantTitle) || fs[0].CheckID != "LOCAL-CERT-006" {
				t.Errorf("want LOCAL-CERT-006 %q, got %+v", tc.wantTitle, fs)
			}
		})
	}
}

func TestExpiryAndValidity(t *testing.T) {
	base := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	now = func() time.Time { return base }
	t.Cleanup(func() { now = time.Now })

	for name, tc := range map[string]struct {
		notAfter time.Time
		want     []finding.Severity
	}{
		"expired":  {base.Add(-day), []finding.Severity{finding.Critical}},
		"20 days":  {base.Add(20 * day), []finding.Severity{finding.High}},
		"60 days":  {base.Add(60 * day), []finding.Severity{finding.Medium}},
		"200 days": {base.Add(200 * day), nil},
	} {
		t.Run(name, func(t *testing.T) {
			cert := parse(t, testidp.CertPEM(t, testidp.CertOpts{Key: testidp.EC256(), NotBefore: base.Add(-300 * day), NotAfter: tc.notAfter}))
			got := severities(certRules(cert, "x"), "LOCAL-CERT-002")
			if len(got) != len(tc.want) || (len(got) == 1 && got[0] != tc.want[0]) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}

	long := parse(t, testidp.CertPEM(t, testidp.CertOpts{Key: testidp.EC256(), NotBefore: base, NotAfter: base.Add(3650 * day)}))
	if got := severities(certRules(long, "x"), "LOCAL-CERT-003"); len(got) != 1 || got[0] != finding.Medium {
		t.Errorf("10-year certificate: got %v", got)
	}
}

func parse(t *testing.T, p []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(p)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKeyRules(t *testing.T) {
	selfSigned2048 := parse(t, testidp.CertPEM(t, testidp.CertOpts{Key: testidp.RSA2048()}))
	r := ids(certRules(selfSigned2048, "x"))
	if len(r["LOCAL-CERT-004"]) != 1 || len(r["LOCAL-CERT-009"]) != 0 {
		t.Errorf("self-signed 2048: want LOCAL-CERT-004 only, got %v", r)
	}

	caSigned2048 := parse(t, testidp.CertPEM(t, testidp.CertOpts{Key: testidp.RSA2048(), CAKey: testidp.RSA2048(), IssuerOrg: "DFN-Verein"}))
	fs := certRules(caSigned2048, "x")
	r = ids(fs)
	if len(r["LOCAL-CERT-004"]) != 0 || len(r["LOCAL-CERT-009"]) != 1 || len(r["LOCAL-CERT-010"]) != 1 {
		t.Errorf("CA-signed 2048: want 009 and 010 only, got %v", r)
	}
	for _, f := range fs {
		if f.Severity != finding.Info {
			t.Errorf("CA-signed 2048 must only produce info findings, got %+v", f)
		}
	}

	le := parse(t, testidp.CertPEM(t, testidp.CertOpts{Key: testidp.EC256(), CAKey: testidp.EC256(), IssuerOrg: "Let's Encrypt"}))
	if got := severities(certRules(le, "x"), "LOCAL-CERT-005"); len(got) != 1 || got[0] != finding.Low {
		t.Errorf("Let's Encrypt: got %v", got)
	}
}

func TestEncryptedKeys(t *testing.T) {
	cert := testidp.CertPEM(t, testidp.CertOpts{Key: testidp.RSA3072()})
	withPassword := `<beans xmlns:p="http://www.springframework.org/schema/p">` +
		`<bean p:privateKeyResource="%{idp.signing.key}" p:privateKeyPassword="pw"/>` +
		`<bean p:privateKeyResource="%{idp.encryption.key}" p:privateKeyPassword="pw"/></beans>`

	for name, tc := range map[string]struct {
		key  []byte
		xml  string
		want int
	}{
		"PKCS#8 encrypted, no password": {testidp.EncryptedKeyPEM(), "", 1},
		"legacy encrypted, no password": {testidp.LegacyEncryptedKeyPEM(), "", 1},
		"encrypted with password":       {testidp.EncryptedKeyPEM(), withPassword, 0},
	} {
		t.Run(name, func(t *testing.T) {
			home := pairHome(t, cert, tc.key, "")
			if tc.xml != "" {
				testidp.Write(t, home, "conf/credentials.xml", []byte(tc.xml), 0o640)
			}
			if got := severities(runCertsOn(t, home), "LOCAL-CERT-007"); len(got) != tc.want {
				t.Errorf("want %d LOCAL-CERT-007, got %v", tc.want, got)
			}
		})
	}
}

func TestKeyCertMismatch(t *testing.T) {
	cert := testidp.CertPEM(t, testidp.CertOpts{Key: testidp.RSA3072()})
	home := pairHome(t, cert, testidp.KeyPEM(t, testidp.EC256()), "")
	r := ids(runCertsOn(t, home))
	if len(r["LOCAL-CERT-008"]) != 1 {
		t.Errorf("want one LOCAL-CERT-008, got %v", r)
	}
}

func TestUnreadableKeyIsError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and a non-root user")
	}
	home := testidp.Home(t, "")
	testidp.DefaultPair(t, home)
	key := filepath.Join(home, "credentials", "idp-signing.key")
	os.Chmod(key, 0)
	_, err := Certs.Run(Target{IdPHome: home})
	if err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "root") {
		t.Errorf("want error naming %s with a root hint, got %v", key, err)
	}
}
