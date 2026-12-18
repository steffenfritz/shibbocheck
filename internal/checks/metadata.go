package checks

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const (
	refDFNMeta    = "https://doku.tid.dfn.de/de:metadata"
	refDFNMetaCfg = "https://doku.tid.dfn.de/de:shibidp:config-metadata"
)

// dfnMetadataSHA256 is the current DFN-AAI metadata signing certificate,
// https://doku.tid.dfn.de/de:metadata (https://www.aai.dfn.de/metadata/dfn-aai.pem),
// CN=GRP: DFN-AAI Metadatasigner, valid 2026-01-27 to 2031-01-26, verified 2026-12-16.
// shortcut: hard-coded; when DFN rotates the certificate, update it and release (later: embedded release data with --fetch-data).
var dfnMetadataSHA256 = "6EFE0872C3C24977AF6731F3AC30F7171703EFFABB6C881497B3E1A5DDA53AA1"

// Metadata checks signature validation of loaded metadata (LOCAL-META-*).
var Metadata = Check{ID: "LOCAL-META", Run: runMetadata}

var placeholderRE = regexp.MustCompile(`%\{([^}]+)\}`)

// expandProps replaces %{name} and %{name:default} with idp.home, IdP
// properties or the default; unknown names without default stay as is.
// Substituted values are expanded again, a few rounds at most (self-references).
func expandProps(v, idpHome string, props map[string]string) string {
	for range 5 {
		next := placeholderRE.ReplaceAllStringFunc(v, func(m string) string {
			name, def, hasDef := strings.Cut(m[2:len(m)-1], ":")
			if name == "idp.home" {
				return idpHome
			}
			if p, ok := props[name]; ok {
				return p
			}
			if hasDef {
				return def
			}
			return m
		})
		if next == v {
			break
		}
		v = next
	}
	return v
}

// colonHex formats an upper-case hex fingerprint as AA:BB:...
func colonHex(h string) string {
	var parts []string
	for i := 0; i+2 <= len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// certSHA256 returns the upper-case hex SHA-256 of the first PEM certificate in data.
func certSHA256(data []byte) (string, bool) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", false
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", false
	}
	sum := sha256.Sum256(block.Bytes)
	return strings.ToUpper(hex.EncodeToString(sum[:])), true
}

type mdSigFilter struct{ certificateFile, requireSignedRoot string }

type mdProvider struct {
	id, typ, url string
	filters      []mdSigFilter
}

// metadataProviders returns the non-chaining providers with the
// SignatureValidation filters found anywhere inside them.
func metadataProviders(path string) ([]*mdProvider, error) {
	var providers []*mdProvider
	var cur *mdProvider
	depth, curDepth := 0, 0
	err := scanXML(path, func(t xml.StartElement) {
		depth++
		switch t.Name.Local {
		case "MetadataProvider":
			if typ := filterType(t); cur == nil && typ != "ChainingMetadataProvider" {
				cur = &mdProvider{id: attrValue(t, "id"), typ: typ, url: attrValue(t, "metadataURL")}
				curDepth = depth
			}
		case "MetadataFilter":
			if cur != nil && filterType(t) == "SignatureValidation" {
				cur.filters = append(cur.filters, mdSigFilter{attrValue(t, "certificateFile"), attrValue(t, "requireSignedRoot")})
			}
		}
	}, func(t xml.EndElement) {
		if cur != nil && depth == curDepth && t.Name.Local == "MetadataProvider" {
			providers = append(providers, cur)
			cur = nil
		}
		depth--
	}, nil)
	return providers, err
}

func runMetadata(t Target) ([]finding.Finding, error) {
	path := filepath.Join(t.IdPHome, "conf", "metadata-providers.xml")
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	props, err := idp.LoadProperties(t.IdPHome)
	if err != nil {
		return nil, err
	}
	providers, err := metadataProviders(path)
	if err != nil {
		return nil, err
	}

	var out []finding.Finding
	add := func(id string, sev finding.Severity, target, title, detail, ref string) {
		out = append(out, finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: ref})
	}
	dfnSeen := false
	for _, p := range providers {
		target := path + " (MetadataProvider " + p.id + ")"
		dfn := strings.Contains(p.url, "aai.dfn.de")
		dfnSeen = dfnSeen || dfn

		if len(p.filters) == 0 {
			if strings.Contains(p.typ, "HTTP") {
				add("LOCAL-META-001", finding.High, target, "Remote metadata loaded without signature validation",
					"metadataURL "+p.url+"; without a SignatureValidation filter, anyone who can tamper with the download can inject SPs that then receive user attributes", refDFNMeta)
			} else {
				add("LOCAL-META-002", finding.Info, target, "Local metadata without signature validation",
					"the content of this "+p.typ+" is not signature-checked; make sure only trusted admins can change it", refDFNMetaCfg)
			}
		}
		for _, f := range p.filters {
			if strings.EqualFold(strings.TrimSpace(f.requireSignedRoot), "false") {
				add("LOCAL-META-003", finding.Medium, target, "SignatureValidation allows an unsigned metadata root",
					`set requireSignedRoot="true" as in the DFN configuration`, refDFNMetaCfg)
			}
			if f.certificateFile == "" {
				continue
			}
			certPath := filepath.FromSlash(expandProps(f.certificateFile, t.IdPHome, props))
			data, err := os.ReadFile(certPath)
			if errors.Is(err, fs.ErrNotExist) {
				add("LOCAL-META-004", finding.High, certPath, "Metadata signing certificate file is missing",
					"configured in MetadataProvider "+p.id+"; the IdP cannot validate this metadata", refDFNMeta)
				continue
			}
			if err != nil {
				return out, fmt.Errorf("reading %s: %w", certPath, err)
			}
			if !dfn {
				continue
			}
			want := colonHex(dfnMetadataSHA256)
			got, ok := certSHA256(data)
			switch {
			case !ok:
				add("LOCAL-META-005", finding.High, certPath, "DFN metadata signing certificate is not a PEM certificate",
					"expected the DFN-AAI Metadatasigner certificate with SHA-256 "+want, refDFNMeta)
			case got != dfnMetadataSHA256:
				add("LOCAL-META-005", finding.High, certPath, "Outdated or wrong DFN metadata signing certificate",
					"found SHA-256 "+colonHex(got)+", expected "+want+" (current DFN-AAI Metadatasigner); DFN metadata cannot be validated with this certificate", refDFNMeta)
			}
		}
	}
	if !dfnSeen {
		add("LOCAL-META-006", finding.Info, path, "No DFN-AAI metadata source configured",
			"no MetadataProvider loads metadata from aai.dfn.de", refDFNMetaCfg)
	}
	return out, nil
}
