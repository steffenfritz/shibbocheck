package testidp

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedPairParsesAndMatches(t *testing.T) {
	home := Home(t, "")
	DefaultPair(t, home)
	certPEM, _ := os.ReadFile(filepath.Join(home, "credentials", "idp-signing.crt"))
	keyPEM, _ := os.ReadFile(filepath.Join(home, "credentials", "idp-signing.key"))
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.(crypto.Signer).Public()
	if !cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(pub) {
		t.Error("generated key does not match certificate")
	}
}
