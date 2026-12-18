package checks

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
)

// RemoteMetadata checks the IdP's published metadata at /idp/shibboleth (REMOTE-MD-*, REMOTE-CERT-*).
var RemoteMetadata = Check{ID: "REMOTE-MD", Run: runRemoteMetadata}

// remoteCertRules applies the local certificate rules and relabels them as remote.
// /idp/shibboleth serves the local idp-metadata.xml, which may lag behind the
// key the IdP signs with and the DFN registration, so the detail says so.
func remoteCertRules(cert *x509.Certificate, target string) []finding.Finding {
	fs := certRules(cert, target)
	sum := sha256.Sum256(cert.Raw)
	src := "; certificate SHA-256 " + colonHex(strings.ToUpper(hex.EncodeToString(sum[:]))) +
		" from metadata/idp-metadata.xml: compare it with idp.signing.cert/idp.encryption.cert (shibbocheck local) and the DFN metadata administration, and update the file"
	for i := range fs {
		fs[i].Mode = "remote"
		fs[i].CheckID = "REMOTE-" + strings.TrimPrefix(fs[i].CheckID, "LOCAL-")
		fs[i].Detail += src
	}
	return fs
}

type mdCert struct {
	der  []byte
	uses []string
}

func runRemoteMetadata(t Target) ([]finding.Finding, error) {
	r, err := remoteGet(t.URL, "/idp/shibboleth")
	if err != nil {
		return nil, err
	}
	notServed := remoteFinding("REMOTE-MD-001", finding.Info, r.url, "IdP metadata not served",
		"/idp/shibboleth does not return an EntityDescriptor; metadata checks skipped", refDFNInstall)
	if r.status != http.StatusOK {
		return []finding.Finding{notServed}, nil
	}

	var certs []*mdCert
	var out []finding.Finding
	use := "signing, encryption"
	var inCert bool
	var text strings.Builder
	root := ""
	dec := xml.NewDecoder(bytes.NewReader(r.body))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return []finding.Finding{notServed}, nil // HTML or broken XML
		}
		switch e := tok.(type) {
		case xml.StartElement:
			if root == "" {
				root = e.Name.Local
				if root != "EntityDescriptor" {
					return []finding.Finding{notServed}, nil
				}
			}
			switch e.Name.Local {
			case "KeyDescriptor":
				use = attrValue(e, "use")
				if use == "" {
					use = "signing, encryption"
				}
			case "X509Certificate":
				inCert = true
				text.Reset()
			}
			for _, a := range []string{"Location", "ResponseLocation"} {
				if loc := attrValue(e, a); strings.HasPrefix(strings.ToLower(loc), "http://") {
					out = append(out, remoteFinding("REMOTE-MD-002", finding.Medium, r.url+" ("+e.Name.Local+")",
						"Metadata endpoint without TLS: "+loc,
						"SAML messages to this endpoint travel unencrypted; publish only https:// endpoints", refDFNInstall))
				}
			}
		case xml.CharData:
			if inCert {
				text.Write(e)
			}
		case xml.EndElement:
			switch e.Name.Local {
			case "X509Certificate":
				inCert = false
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text.String()), ""))
				if err != nil {
					continue
				}
				i := slices.IndexFunc(certs, func(c *mdCert) bool { return bytes.Equal(c.der, der) })
				if i < 0 {
					certs = append(certs, &mdCert{der: der})
					i = len(certs) - 1
				}
				for _, u := range strings.Split(use, ", ") {
					if !slices.Contains(certs[i].uses, u) {
						certs[i].uses = append(certs[i].uses, u)
					}
				}
			case "KeyDescriptor":
				use = "signing, encryption" // X509Certificate outside KeyDescriptor is not expected
			}
		}
	}
	if root == "" {
		return []finding.Finding{notServed}, nil
	}

	for _, c := range certs {
		cert, err := x509.ParseCertificate(c.der)
		if err != nil {
			continue
		}
		slices.Sort(c.uses)
		out = append(out, remoteCertRules(cert, r.url+" ("+strings.Join(c.uses, ", ")+" certificate)")...)
	}
	return out, nil
}
