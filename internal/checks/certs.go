package checks

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const refBSI = "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR03116/BSI-TR-03116-4.pdf"

// Certs checks the SAML signing and encryption certificates and keys (LOCAL-CERT-*).
var Certs = Check{ID: "LOCAL-CERT", Run: runCerts}

// now is replaced in tests.
var now = time.Now

const day = 24 * time.Hour

type credFile struct {
	path     string
	isKey    bool
	purposes []string
}

func (f *credFile) target() string {
	return f.path + " (" + strings.Join(f.purposes, ", ") + ")"
}

func certFinding(id string, sev finding.Severity, target, title, detail, ref string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: ref}
}

func runCerts(t Target) ([]finding.Finding, error) {
	creds, err := idp.Credentials(t.IdPHome)
	if err != nil {
		return nil, err
	}
	pwRefs, _, err := idp.KeyPasswords(t.IdPHome)
	if err != nil {
		return nil, err
	}

	// One entry per distinct file, so a file shared by signing and encryption is judged once.
	var files []*credFile
	byPath := map[string]*credFile{}
	add := func(path string, isKey bool, purpose string) {
		if f, ok := byPath[path]; ok {
			if !slices.Contains(f.purposes, purpose) {
				f.purposes = append(f.purposes, purpose)
			}
			return
		}
		f := &credFile{path: path, isKey: isKey, purposes: []string{purpose}}
		byPath[path] = f
		files = append(files, f)
	}
	for _, c := range creds {
		add(c.CertPath, false, c.Name+" cert")
		add(c.KeyPath, true, c.Name+" key")
	}

	var out []finding.Finding
	certs := map[string]*x509.Certificate{}
	pubKeys := map[string]crypto.PublicKey{}
	encrypted := map[string]bool{}

	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			out = append(out, certFinding("LOCAL-CERT-001", finding.High, f.target(),
				"Configured certificate or key file is missing", "the IdP cannot start with a missing credential", refDFNCerts))
			continue
		}
		if err != nil {
			return out, fmt.Errorf("cannot read %s: %w (run shibbocheck as root or as the IdP user)", f.path, err)
		}
		block, pemFindings := checkPEM(data, f.target())
		out = append(out, pemFindings...)
		if block == nil {
			continue
		}
		if f.isKey {
			if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
				encrypted[f.path] = true
				continue
			}
			key, err := parsePrivateKey(block.Bytes)
			if err != nil {
				out = append(out, certFinding("LOCAL-CERT-006", finding.Medium, f.target(),
					"Private key cannot be parsed", err.Error(), refDFNCerts))
				continue
			}
			pubKeys[f.path] = key.Public()
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			out = append(out, certFinding("LOCAL-CERT-006", finding.Medium, f.target(),
				"Certificate cannot be parsed", err.Error(), refDFNCerts))
			continue
		}
		certs[f.path] = cert
		out = append(out, certRules(cert, f.target())...)
	}

	reported007 := map[string]bool{}
	reportedPair := map[[2]string]bool{}
	for _, c := range creds {
		if encrypted[c.KeyPath] && !reported007[c.KeyPath] && !idp.HasPassword(t.IdPHome, c, pwRefs) {
			reported007[c.KeyPath] = true
			out = append(out, certFinding("LOCAL-CERT-007", finding.Medium, byPath[c.KeyPath].target(),
				"Encrypted private key without configured password",
				fmt.Sprintf("the IdP cannot load the key; set privateKeyPassword on the bean in conf/credentials.xml that references %%{%s}, or store the key unencrypted as DFN recommends", c.KeyProp),
				refDFNCerts))
		}
		cert, pub := certs[c.CertPath], pubKeys[c.KeyPath]
		pair := [2]string{c.CertPath, c.KeyPath}
		if cert == nil || pub == nil || reportedPair[pair] {
			continue
		}
		reportedPair[pair] = true
		if eq, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && !eq.Equal(pub) {
			out = append(out, certFinding("LOCAL-CERT-008", finding.High, byPath[c.CertPath].target(),
				"Private key does not match certificate",
				"key "+c.KeyPath+" does not belong to this certificate; the IdP signs or decrypts with a key that is not in its metadata",
				refDFNCerts))
		}
	}
	return out, nil
}

// checkPEM applies the DFN format rules and returns the first PEM block, or
// nil if the file is not usable PEM.
func checkPEM(data []byte, target string) (*pem.Block, []finding.Finding) {
	var out []finding.Finding
	bad := func(title string) {
		out = append(out, certFinding("LOCAL-CERT-006", finding.Medium, target, title,
			"DFN: PEM only, first line \"-----BEGIN\", no comments, no trailing whitespace", refDFNCerts))
	}
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		if len(data) > 0 && data[0] == 0x30 {
			bad("File is DER, not PEM; DER is not supported")
		} else {
			bad("File is not PEM")
		}
		return nil, out
	}
	if !bytes.HasPrefix(data, []byte("-----BEGIN")) {
		bad("First line must start with -----BEGIN")
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if n := len(line); n > 0 && (line[n-1] == ' ' || line[n-1] == '\t' || line[n-1] == '\r') {
			bad("Lines end with spaces or invisible characters (e.g. Windows line endings)")
			break
		}
	}
	block, _ := pem.Decode(data)
	if block == nil {
		bad("No valid PEM block found")
	}
	return block, out
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, errors.New("unsupported PKCS#8 key type")
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("not a PKCS#8, PKCS#1 or EC private key")
}

var pkcs1v15 = []x509.SignatureAlgorithm{x509.MD5WithRSA, x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA}

func certRules(cert *x509.Certificate, target string) []finding.Finding {
	var out []finding.Finding
	expiry := cert.NotAfter.UTC().Format("2006-01-02")
	switch left := cert.NotAfter.Sub(now()); {
	case left < 0:
		out = append(out, certFinding("LOCAL-CERT-002", finding.Critical, target, "Certificate has expired",
			"expired on "+expiry+"; DFN removes entities with expired certificates from the federation automatically", refDFNCerts))
	case left < 30*day:
		out = append(out, certFinding("LOCAL-CERT-002", finding.High, target, "Certificate expires in less than 30 days",
			"expires on "+expiry+"; key rollover needs at least 24 hours of waiting time", refDFNCerts))
	case left < 90*day:
		out = append(out, certFinding("LOCAL-CERT-002", finding.Medium, target, "Certificate expires in less than 90 days",
			"expires on "+expiry, refDFNCerts))
	}

	if days := int(cert.NotAfter.Sub(cert.NotBefore) / day); days > 1170 {
		out = append(out, certFinding("LOCAL-CERT-003", finding.Medium, target, "Certificate validity period too long",
			fmt.Sprintf("valid for %d days; DFN allows at most 1170 days (39 months)", days), refDFNCerts))
	}

	selfSigned := bytes.Equal(cert.RawIssuer, cert.RawSubject)
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		if bits < 3072 && selfSigned {
			out = append(out, certFinding("LOCAL-CERT-004", finding.High, target, "Self-signed certificate with RSA key below 3072 bits",
				fmt.Sprintf("RSA %d bits; DFN requires at least 3072 bits for self-signed certificates", bits), refDFNCerts))
		} else if bits < 3072 {
			// shortcut: local-CA certificates land here although DFN treats them like self-signed; upgrade if local CAs are common.
			out = append(out, certFinding("LOCAL-CERT-009", finding.Info, target, "RSA key below 3072 bits (BSI hardening)",
				fmt.Sprintf("RSA %d bits; BSI TR-03116-4 requires at least 3072 bits", bits), refBSI))
		}
	case *ecdsa.PublicKey:
		if bits := pub.Curve.Params().BitSize; bits < 256 {
			out = append(out, certFinding("LOCAL-CERT-009", finding.Info, target, "ECDSA key below 256 bits (BSI hardening)",
				fmt.Sprintf("ECDSA %d bits; BSI TR-03116-4 requires at least 256 bits", bits), refBSI))
		}
	}

	if slices.Contains(cert.Issuer.Organization, "Let's Encrypt") {
		out = append(out, certFinding("LOCAL-CERT-005", finding.Low, target, "Let's Encrypt certificate used for SAML",
			"DFN strongly discourages Let's Encrypt certificates because they are valid for only 90 days", "https://doku.tid.dfn.de/de:certificates"))
	}
	if slices.Contains(pkcs1v15, cert.SignatureAlgorithm) {
		out = append(out, certFinding("LOCAL-CERT-010", finding.Info, target, "Certificate signed with RSA PKCS#1 v1.5 (BSI hardening)",
			cert.SignatureAlgorithm.String()+"; BSI TR-03116-4 allowed PKCS#1 v1.5 certificate signatures only until 2025", refBSI))
	}
	return out
}
