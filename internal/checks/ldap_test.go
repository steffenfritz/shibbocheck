package checks

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

func runLDAPTest(t *testing.T, ldapProps string, files map[string]string) []finding.Finding {
	t.Helper()
	home := testidp.Home(t, "")
	testidp.Write(t, home, "conf/ldap.properties", []byte(ldapProps), 0o644)
	for rel, data := range files {
		testidp.Write(t, home, rel, []byte(data), 0o644)
	}
	fs, err := LDAP.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

const dfnLDAP = `idp.authn.LDAP.authenticator = bindSearchAuthenticator
idp.authn.LDAP.ldapURL = ldaps://ldap.example.org:636
idp.authn.LDAP.useStartTLS = false
idp.authn.LDAP.sslConfig = certificateTrust
idp.authn.LDAP.trustCertificates = %{idp.home}/credentials/ldap-ca.pem
idp.attribute.resolver.LDAP.ldapURL = %{idp.authn.LDAP.ldapURL}
`

var withCA = map[string]string{"credentials/ldap-ca.pem": "dummy"}

func TestLDAP(t *testing.T) {
	for name, tc := range map[string]struct {
		props string
		files map[string]string
		want  []string
	}{
		"no LDAP":     {"", nil, nil},
		"DFN example": {dfnLDAP, withCA, nil},
		"plain LDAP": {"idp.authn.LDAP.ldapURL = ldap://ldap.example.org\nidp.authn.LDAP.useStartTLS = false\n",
			nil, []string{"LOCAL-LDAP-001/high"}},
		"StartTLS by default": {"idp.authn.LDAP.ldapURL = ldap://ldap.example.org\nidp.authn.LDAP.trustCertificates = credentials/ldap-ca.pem\n",
			withCA, nil},
		"TLS disabled": {"idp.authn.LDAP.ldapURL = ldaps://ldap.example.org\nidp.authn.LDAP.sslConfig = disabled\n",
			nil, []string{"LOCAL-LDAP-001/high"}},
		"loopback": {"idp.authn.LDAP.ldapURL = ldap://localhost:10389\nidp.authn.LDAP.useStartTLS = false\n",
			nil, []string{"LOCAL-LDAP-001/info"}},
		"loopback IPv4": {"idp.authn.LDAP.ldapURL = ldap://127.0.0.1:389\nidp.authn.LDAP.useStartTLS = false\n",
			nil, []string{"LOCAL-LDAP-001/info"}},
		"loopback IPv6": {"idp.authn.LDAP.ldapURL = ldap://[::1]:389\nidp.authn.LDAP.useStartTLS = false\n",
			nil, []string{"LOCAL-LDAP-001/info"}},
		"one of several URLs not loopback": {"idp.authn.LDAP.ldapURL = ldap://127.0.0.1 ldap://ldap.example.org\nidp.authn.LDAP.useStartTLS = false\n",
			nil, []string{"LOCAL-LDAP-001/high"}},
		"jvmTrust": {"idp.authn.LDAP.ldapURL = ldaps://ldap.example.org\nidp.authn.LDAP.sslConfig = jvmTrust\n",
			nil, []string{"LOCAL-LDAP-002/medium"}},
		"trust anchor unset": {"idp.authn.LDAP.ldapURL = ldaps://ldap.example.org\n",
			nil, []string{"LOCAL-LDAP-003/medium"}},
		"trust anchor file missing": {dfnLDAP, nil, []string{"LOCAL-LDAP-003/medium"}},
		"keyStoreTrust": {"idp.authn.LDAP.ldapURL = ldaps://ldap.example.org\nidp.authn.LDAP.sslConfig = keyStoreTrust\n",
			nil, nil},
		"resolver split off": {dfnLDAP + "idp.attribute.resolver.LDAP.ldapURL = ldap://dir.example.org\nidp.attribute.resolver.LDAP.useStartTLS = false\n",
			withCA, []string{"LOCAL-LDAP-001/high"}},
		"hostname verification off": {dfnLDAP, map[string]string{
			"credentials/ldap-ca.pem": "dummy",
			"conf/attribute-resolver.xml": `<AttributeResolver xmlns="urn:mace:shibboleth:2.0:resolver" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <DataConnector id="myLDAP" xsi:type="LDAPDirectory" ldapURL="%{idp.attribute.resolver.LDAP.ldapURL}" disableHostnameVerification="true"/>
</AttributeResolver>`,
		}, []string{"LOCAL-LDAP-004/high"}},
	} {
		t.Run(name, func(t *testing.T) {
			fs := runLDAPTest(t, tc.props, tc.files)
			if got := aclIDs(fs); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLDAPTargets(t *testing.T) {
	fs := runLDAPTest(t, "idp.authn.LDAP.ldapURL = ldaps://ldap.example.org\nidp.authn.LDAP.trustCertificates = %{idp.home}/credentials/missing.pem\n", nil)
	if len(fs) != 1 || !strings.Contains(fs[0].Title, "missing.pem") || !strings.Contains(fs[0].Target, "(authentication)") {
		t.Errorf("want one finding for authentication naming missing.pem, got %+v", fs)
	}

	fs = runLDAPTest(t, dfnLDAP+"idp.attribute.resolver.LDAP.ldapURL = ldap://dir.example.org\nidp.attribute.resolver.LDAP.useStartTLS = false\n", withCA)
	if len(fs) != 1 || !strings.Contains(fs[0].Target, "(attribute resolution)") {
		t.Errorf("want finding for attribute resolution, got %+v", fs)
	}

	fs = runLDAPTest(t, dfnLDAP, map[string]string{
		"credentials/ldap-ca.pem":     "dummy",
		"conf/attribute-resolver.xml": `<AttributeResolver><DataConnector id="myLDAP" disableHostnameVerification="true"/></AttributeResolver>`,
	})
	if len(fs) != 1 || fs[0].Target != "conf/attribute-resolver.xml (connector myLDAP)" {
		t.Errorf("want target naming file and connector, got %+v", fs)
	}
}

func TestLDAPShippedConfig(t *testing.T) {
	shipped, err := os.ReadFile("testdata/ldap-5.3.0.properties") // verbatim from IdP 5.3.0 idp-conf-impl
	if err != nil {
		t.Fatal(err)
	}
	if fs := runLDAPTest(t, string(shipped), nil); len(fs) != 0 {
		t.Errorf("shipped ldap.properties must give no findings, got %+v", fs)
	}
	if fs := runLDAPTest(t, "idp.authn.LDAP.ldapURL = ldaps://127.0.0.1\nidp.authn.LDAP.sslConfig = jvmTrust\n", nil); len(fs) != 0 {
		t.Errorf("loopback jvmTrust must give no findings, got %+v", fs)
	}
	fs := runLDAPTest(t, "idp.authn.LDAP.ldapURL = ldaps://ldap.example.org\nidp.authn.LDAP.trustCertificates = undefined\n", nil)
	if got := aclIDs(fs); !reflect.DeepEqual(got, []string{"LOCAL-LDAP-003/medium"}) || !strings.Contains(fs[0].Title, "not configured") {
		t.Errorf("undefined trust anchor counts as unset, got %+v", fs)
	}
}

func TestExpandProps(t *testing.T) {
	props := map[string]string{"a": "%{idp.home}/x", "self": "%{self}", "empty": ""}
	for in, want := range map[string]string{
		"%{a}":            "/h/x",
		"%{a:dflt}":       "/h/x",
		"%{missing:dflt}": "dflt",
		"%{missing:}":     "",
		"%{missing}":      "%{missing}",
		"%{empty:dflt}":   "",
		"%{self}":         "%{self}",
		"p=%{idp.home}":   "p=/h",
	} {
		if got := expandProps(in, "/h", props); got != want {
			t.Errorf("expandProps(%q) = %q, want %q", in, got, want)
		}
	}
}
