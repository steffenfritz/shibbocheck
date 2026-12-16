//go:build !windows

package checks

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

func runPermsOn(t *testing.T, home string) map[string][]string {
	t.Helper()
	fs, err := Perms.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	return ids(fs)
}

func TestPermTargets(t *testing.T) {
	home := testidp.Home(t, "idp.encryption.key = %{idp.home}/missing.key\n")
	testidp.Write(t, home, "credentials/idp-signing.key", []byte("k"), 0o600)
	testidp.Write(t, home, "credentials/idp-signing.crt", []byte("c"), 0o644)
	testidp.Write(t, home, "credentials/sealer.kver", []byte("v"), 0o644)
	testidp.Write(t, home, "credentials/sealer.jks", []byte("j"), 0o600)
	testidp.Write(t, home, "credentials/secrets.properties", []byte("s"), 0o600)
	testidp.Write(t, home, "conf/credentials.xml", []byte(`<beans/>`), 0o644)

	targets, err := permTargets(home)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, pt := range targets {
		rel, _ := filepath.Rel(home, pt.path)
		got[rel] = true
	}
	for _, want := range []string{"credentials", "credentials/idp-signing.key", "credentials/sealer.jks", "credentials/secrets.properties", "missing.key"} {
		if !got[filepath.FromSlash(want)] {
			t.Errorf("missing target %s (got %v)", want, got)
		}
	}
	for _, not := range []string{"credentials/idp-signing.crt", "credentials/sealer.kver", "conf/credentials.xml"} {
		if got[filepath.FromSlash(not)] {
			t.Errorf("%s must not be a target", not)
		}
	}

	// The missing configured key is skipped without a finding; public files stay silent.
	r := runPermsOn(t, home)
	if len(r["LOCAL-PERM-001"])+len(r["LOCAL-PERM-002"]) != 0 {
		t.Errorf("unexpected findings: %v", r)
	}
}

func TestPermRules(t *testing.T) {
	for name, tc := range map[string]struct {
		keyMode os.FileMode
		dirMode os.FileMode
		want    []string
		notWant []string
	}{
		"world-readable key": {0o644, 0o750, []string{"LOCAL-PERM-001"}, []string{"LOCAL-PERM-003"}},
		"group-readable key": {0o640, 0o750, []string{"LOCAL-PERM-003"}, []string{"LOCAL-PERM-001", "LOCAL-PERM-002"}},
		"owner-only key":     {0o600, 0o750, []string{"LOCAL-PERM-003"}, []string{"LOCAL-PERM-001", "LOCAL-PERM-002"}},
		"group-writable dir": {0o600, 0o775, []string{"LOCAL-PERM-002"}, []string{"LOCAL-PERM-001"}},
		"group-writable key": {0o660, 0o750, []string{"LOCAL-PERM-002"}, []string{"LOCAL-PERM-003"}},
	} {
		t.Run(name, func(t *testing.T) {
			home := testidp.Home(t, "")
			testidp.Write(t, home, "credentials/idp-signing.key", []byte("k"), tc.keyMode)
			if err := os.Chmod(filepath.Join(home, "credentials"), tc.dirMode); err != nil {
				t.Fatal(err)
			}
			r := runPermsOn(t, home)
			for _, id := range tc.want {
				if len(r[id]) == 0 {
					t.Errorf("want %s, got %v", id, r)
				}
			}
			for _, id := range tc.notWant {
				if len(r[id]) != 0 {
					t.Errorf("did not want %s, got %v", id, r)
				}
			}
		})
	}
}

func TestPermCredentialsXMLWithPassword(t *testing.T) {
	home := testidp.Home(t, "")
	xmlPath := testidp.Write(t, home, "conf/credentials.xml",
		[]byte(`<beans xmlns:p="http://www.springframework.org/schema/p"><bean p:privateKeyResource="%{idp.signing.key}" p:privateKeyPassword="pw"/></beans>`), 0o644)
	r := runPermsOn(t, home)
	if len(r["LOCAL-PERM-001"]) != 1 || r["LOCAL-PERM-001"][0] != xmlPath {
		t.Errorf("want LOCAL-PERM-001 for credentials.xml, got %v", r)
	}
}

func TestPermPublicPEM(t *testing.T) {
	home := testidp.Home(t, "")
	cert := testidp.CertPEM(t, testidp.CertOpts{Key: testidp.EC256()})
	pub := testidp.Write(t, home, "credentials/dfn-aai.pem", cert, 0o644)
	combined := testidp.Write(t, home, "credentials/combined.pem", append(append([]byte{}, cert...), testidp.KeyPEM(t, testidp.EC256())...), 0o644)

	r := runPermsOn(t, home)
	for _, target := range r["LOCAL-PERM-001"] {
		if target == pub {
			t.Errorf("certificate-only PEM must be public, got LOCAL-PERM-001 for %s", pub)
		}
	}
	found := false
	for _, target := range r["LOCAL-PERM-001"] {
		found = found || target == combined
	}
	if !found {
		t.Errorf("cert+key PEM must stay covered, got %v", r)
	}
}
