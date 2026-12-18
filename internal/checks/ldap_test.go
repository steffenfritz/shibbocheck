package checks

import (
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
