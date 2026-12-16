package idp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, home, rel, content string) {
	t.Helper()
	p := filepath.Join(home, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseProperties(t *testing.T) {
	got := ParseProperties("# comment\n! also comment\n" +
		"a = 1\n" +
		"b: two words\n" +
		"  c=x\\\n    y\n" +
		"d=\n" +
		"noseparator\n")
	want := map[string]string{"a": "1", "b": "two words", "c": "xy", "d": ""}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
}

func TestCredentialsDefaults(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/idp.properties", "idp.entityID = https://idp.example.org\n")
	creds, err := Credentials(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 2 {
		t.Fatalf("want signing and encryption, got %+v", creds)
	}
	if creds[0].KeyPath != filepath.Join(home, "credentials", "idp-signing.key") ||
		creds[1].CertPath != filepath.Join(home, "credentials", "idp-encryption.crt") {
		t.Errorf("wrong defaults: %+v", creds)
	}
}

func TestCredentialsFromProperties(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/idp.properties",
		"idp.searchForProperties = true\n"+
			"idp.signing.cert = %{idp.home}/credentials/my.crt\n"+
			"idp.signing.key = /etc/ssl/private/idp.key\n"+
			"idp.encryption.key.2 = %{idp.home}/credentials/old.key\n"+
			"idp.encryption.cert.2 = %{idp.home}/credentials/old.crt\n")
	write(t, home, "conf/authn/authn.properties",
		"idp.encryption.cert = %{idp.home}/credentials/enc-from-authn.crt\n"+
			"idp.signing.key = %{idp.home}/must-not-win.key\n")
	creds, err := Credentials(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 3 {
		t.Fatalf("want 3 credentials, got %+v", creds)
	}
	if creds[0].CertPath != filepath.Join(home, "credentials", "my.crt") {
		t.Errorf("signing cert: %s", creds[0].CertPath)
	}
	if creds[0].KeyPath != filepath.Clean(filepath.FromSlash("/etc/ssl/private/idp.key")) {
		t.Errorf("idp.properties must take precedence, got %s", creds[0].KeyPath)
	}
	if creds[1].CertPath != filepath.Join(home, "credentials", "enc-from-authn.crt") {
		t.Errorf("encryption cert from other file: %s", creds[1].CertPath)
	}
	if creds[2].Name != "encryption.2" || creds[2].KeyPath != filepath.Join(home, "credentials", "old.key") {
		t.Errorf("encryption.2: %+v", creds[2])
	}
}

func TestAdditionalPropertiesWithoutSearch(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/idp.properties", "idp.additionalProperties = /credentials/secrets.properties\n")
	write(t, home, "credentials/secrets.properties", "idp.signing.key = %{idp.home}/s.key\n")
	write(t, home, "conf/other.properties", "idp.signing.cert = %{idp.home}/ignored.crt\n")
	creds, err := Credentials(home)
	if err != nil {
		t.Fatal(err)
	}
	if creds[0].KeyPath != filepath.Join(home, "s.key") {
		t.Errorf("additionalProperties not loaded: %s", creds[0].KeyPath)
	}
	if creds[0].CertPath != filepath.Join(home, "credentials", "idp-signing.crt") {
		t.Errorf("conf/ must not be searched without searchForProperties: %s", creds[0].CertPath)
	}
}

func TestCredentialsErrors(t *testing.T) {
	if _, err := Credentials(t.TempDir()); err == nil || !strings.Contains(err.Error(), "idp.properties") {
		t.Errorf("missing idp.properties: %v", err)
	}
	home := t.TempDir()
	write(t, home, "conf/idp.properties", "idp.signing.key = %{idp.credentials}/k.key\n")
	if _, err := Credentials(home); err == nil || !strings.Contains(err.Error(), "idp.signing.key") {
		t.Errorf("unknown placeholder: %v", err)
	}
}

// Structure as shipped with IdP 5.3.0 (conf/credentials.xml), plus a password.
const shippedCredentialsXML = `<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:p="http://www.springframework.org/schema/p"
       xmlns:util="http://www.springframework.org/schema/util">
    <util:list id="shibboleth.SigningCredentials">
        <ref bean="shibboleth.DefaultSigningCredential" />
    </util:list>
    <bean id="shibboleth.DefaultSigningCredential" parent="shibboleth.BasicX509CredentialFactoryBean"
        p:privateKeyResource="%{idp.signing.key}"
        p:privateKeyPassword="secret"
        p:certificateResource="%{idp.signing.cert}"
        p:entityId-ref="entityID" />
    <util:list id="shibboleth.DefaultEncryptionCredentials">
        <bean parent="shibboleth.BasicX509CredentialFactoryBean"
            p:privateKeyResource="%{idp.encryption.key}"
            p:certificateResource="%{idp.encryption.cert}"
            p:entityId-ref="entityID" />
        <!-- <bean p:privateKeyResource="%{idp.encryption.key.2}" p:privateKeyPassword="x" /> -->
    </util:list>
    <bean parent="shibboleth.BasicX509CredentialFactoryBean">
        <property name="privateKey" value="/etc/ssl/private/other.key" />
        <property name="privateKeyPassword" value="pw" />
    </bean>
</beans>`

func TestKeyPasswords(t *testing.T) {
	home := t.TempDir()
	write(t, home, "conf/credentials.xml", shippedCredentialsXML)
	refs, anyPW, err := KeyPasswords(home)
	if err != nil {
		t.Fatal(err)
	}
	if !anyPW || len(refs) != 2 {
		t.Fatalf("got refs %v, any %v", refs, anyPW)
	}
	signing := Credential{KeyProp: "idp.signing.key", KeyPath: filepath.Join(home, "credentials", "idp-signing.key")}
	encryption := Credential{KeyProp: "idp.encryption.key", KeyPath: filepath.Join(home, "credentials", "idp-encryption.key")}
	byPath := Credential{KeyProp: "idp.encryption.key.2", KeyPath: filepath.Clean(filepath.FromSlash("/etc/ssl/private/other.key"))}
	if !HasPassword(home, signing, refs) {
		t.Error("signing key has a password via placeholder")
	}
	if HasPassword(home, encryption, refs) {
		t.Error("encryption key has no password (the commented-out bean must not count)")
	}
	if !HasPassword(home, byPath, refs) {
		t.Error("path reference via <property> must match")
	}
}

func TestKeyPasswordsMissingFile(t *testing.T) {
	refs, anyPW, err := KeyPasswords(t.TempDir())
	if err != nil || anyPW || refs != nil {
		t.Errorf("got %v %v %v", refs, anyPW, err)
	}
}
