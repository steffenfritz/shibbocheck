// Package testidp builds throwaway IdP home directories with generated keys
// and certificates for tests. It must only be imported from _test.go files.
package testidp

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var (
	rsa2048, rsa3072           *rsa.PrivateKey
	ec256                      *ecdsa.PrivateKey
	once2048, once3072, onceEC sync.Once
)

// RSA2048, RSA3072 and EC256 return keys generated once per test binary.
func RSA2048() *rsa.PrivateKey {
	once2048.Do(func() { rsa2048 = must(rsa.GenerateKey(rand.Reader, 2048)) })
	return rsa2048
}

func RSA3072() *rsa.PrivateKey {
	once3072.Do(func() { rsa3072 = must(rsa.GenerateKey(rand.Reader, 3072)) })
	return rsa3072
}

func EC256() *ecdsa.PrivateKey {
	onceEC.Do(func() { ec256 = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) })
	return ec256
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// CertOpts describes a certificate to generate.
type CertOpts struct {
	Key       crypto.Signer // subject key
	NotBefore time.Time     // zero: now - 1 day
	NotAfter  time.Time     // zero: now + 365 days
	CAKey     crypto.Signer // nil: self-signed
	IssuerOrg string        // organization of the CA (only with CAKey)
}

// CertPEM returns a PEM certificate for opts.
func CertPEM(t *testing.T, o CertOpts) []byte {
	t.Helper()
	now := time.Now()
	if o.NotBefore.IsZero() {
		o.NotBefore = now.Add(-24 * time.Hour)
	}
	if o.NotAfter.IsZero() {
		o.NotAfter = now.Add(365 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "idp.example.org"},
		NotBefore:    o.NotBefore,
		NotAfter:     o.NotAfter,
	}
	parent, signer := tmpl, o.Key
	if o.CAKey != nil {
		parent = &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Test CA", Organization: []string{o.IssuerOrg}},
		}
		signer = o.CAKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, o.Key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// KeyPEM returns an unencrypted PKCS#8 PEM key.
func KeyPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// EncryptedKeyPEM returns a PKCS#8 "ENCRYPTED PRIVATE KEY" block. The content
// is random, since the checks only look at the block type and never decrypt.
func EncryptedKeyPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: must(randomBytes(64))})
}

// LegacyEncryptedKeyPEM returns an OpenSSL "traditional" encrypted key block.
func LegacyEncryptedKeyPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"},
		Bytes:   must(randomBytes(64)),
	})
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// Home creates an IdP home with conf/idp.properties (props appended), the
// shipped conf/logback.xml, dist/idp.installed.version (5.3.0) and a
// credentials/ directory, and returns its path.
func Home(t *testing.T, props string) string {
	t.Helper()
	home := t.TempDir()
	Write(t, home, "conf/idp.properties", []byte("idp.searchForProperties = true\n"+props), 0o644)
	Write(t, home, "conf/logback.xml", []byte(ShippedLogback), 0o644)
	Write(t, home, "dist/idp.installed.version", []byte("idp.installed.version = 5.3.0\n"), 0o644)
	if err := os.MkdirAll(filepath.Join(home, "credentials"), 0o750); err != nil {
		t.Fatal(err)
	}
	return home
}

// Write writes data to home/rel with mode, creating parent directories.
func Write(t *testing.T, home, rel string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(home, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // WriteFile is subject to umask
		t.Fatal(err)
	}
	return p
}

// DefaultPair writes a valid self-signed RSA-3072 signing and encryption pair
// (the same key and certificate for both) with mode 0600 for keys.
func DefaultPair(t *testing.T, home string) {
	t.Helper()
	cert := CertPEM(t, CertOpts{Key: RSA3072()})
	key := KeyPEM(t, RSA3072())
	for _, n := range []string{"idp-signing", "idp-encryption"} {
		Write(t, home, "credentials/"+n+".crt", cert, 0o644)
		Write(t, home, "credentials/"+n+".key", key, 0o600)
	}
}

// ShippedLogback is a trimmed excerpt of the IdP 5.3.0 conf/logback.xml structure.
const ShippedLogback = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <variable file="${idp.home}/conf/idp.properties" />
    <variable name="idp.logfiles" value="${idp.logfiles:-${idp.home}/logs}" />
    <variable name="idp.loghistory" value="${idp.loghistory:-180}" />
    <variable name="idp.loglevel.idp" value="${idp.loglevel.idp:-INFO}" />
    <variable name="idp.loglevel.messages" value="${idp.loglevel.messages:-INFO}" />
    <variable name="idp.loglevel.encryption" value="${idp.loglevel.encryption:-INFO}" />
    <variable name="idp.loglevel.opensaml" value="${idp.loglevel.opensaml:-INFO}" />
    <logger name="net.shibboleth.idp" level="${idp.loglevel.idp}"/>
    <logger name="org.opensaml.saml" level="${idp.loglevel.opensaml}"/>
    <logger name="PROTOCOL_MESSAGE" level="${idp.loglevel.messages}" />
    <logger name="org.opensaml.saml.saml2.encryption.Encrypter" level="${idp.loglevel.encryption}" />
    <logger name="org.opensaml.saml.saml2.encryption.Decrypter" level="${idp.loglevel.encryption}" />
    <!--
    <logger name="Shibboleth-Audit.Password" level="ALL" additivity="false"/>
    -->
    <root level="${idp.loglevel.root:-INFO}">
        <appender-ref ref="IDP_PROCESS"/>
    </root>
</configuration>`
