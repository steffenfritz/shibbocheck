package checks

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const (
	refDFNEnc   = "https://doku.tid.dfn.de/de:shibidp:config-encryption"
	encGCM      = "shibboleth.EncryptionConfiguration.GCM"
	encCBC      = "shibboleth.EncryptionConfiguration.CBC"
	secCfgCBC   = "shibboleth.SecurityConfiguration.CBC"
	overrideBy  = "RelyingPartyByName"
	overrideTag = "RelyingPartyByTag"
)

// Encryption checks the assertion encryption configuration (LOCAL-ENC-*).
var Encryption = Check{ID: "LOCAL-ENC", Run: runEncryption}

func encFinding(id string, sev finding.Severity, target, title, detail string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: refDFNEnc}
}

func runEncryption(t Target) ([]finding.Finding, error) {
	props, err := idp.LoadProperties(t.IdPHome)
	if err != nil {
		return nil, err
	}
	var out []finding.Finding
	switch cfg, ok := props["idp.encryption.config"]; {
	case !ok || cfg == "":
		out = append(out, encFinding("LOCAL-ENC-002", finding.Low, "idp.encryption.config",
			"Assertion encryption algorithm not set explicitly",
			"set idp.encryption.config = "+encGCM+"; the effective default depends on whether the IdP was upgraded from v3"))
	case cfg == encCBC:
		out = append(out, encFinding("LOCAL-ENC-001", finding.Medium, "idp.encryption.config",
			"Assertions are encrypted with AES-CBC",
			"DFN no longer considers AES-CBC secure; set idp.encryption.config = "+encGCM+" and add per-SP exceptions only where needed"))
	case cfg != encGCM:
		out = append(out, encFinding("LOCAL-ENC-005", finding.Info, "idp.encryption.config",
			"Custom encryption configuration not evaluated", "idp.encryption.config = "+cfg))
	}

	rp, err := relyingPartyCBC(filepath.Join(t.IdPHome, "conf", "relying-party.xml"))
	if err != nil {
		return out, err
	}
	out = append(out, rp...)
	md, err := algorithmFilterOrder(filepath.Join(t.IdPHome, "conf", "metadata-providers.xml"))
	if err != nil {
		return out, err
	}
	return append(out, md...), nil
}

// scanXML calls start, end and (if non-nil) text for each token; a missing file is not an error.
func scanXML(path string, start func(xml.StartElement), end func(xml.EndElement), text func(xml.CharData)) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	defer f.Close()
	dec := xml.NewDecoder(f)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			start(t)
		case xml.EndElement:
			end(t)
		case xml.CharData:
			if text != nil {
				text(t)
			}
		}
	}
}

func attrValue(t xml.StartElement, local string) string {
	for _, a := range t.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

var quoted = regexp.MustCompile(`'([^']+)'`)

// relyingPartyIDs extracts IDs from a plain value or a SpEL list like #{{'a', 'b'}}.
func relyingPartyIDs(v string) []string {
	if m := quoted.FindAllStringSubmatch(v, -1); m != nil {
		ids := make([]string, len(m))
		for i, s := range m {
			ids[i] = s[1]
		}
		return ids
	}
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
}

// relyingPartyCBC reports per-SP CBC overrides (info) and CBC references
// outside an override bean, which apply to all SPs (medium).
func relyingPartyCBC(path string) ([]finding.Finding, error) {
	type elem struct {
		override bool
		cbc      bool
		ids      []string
	}
	var stack []*elem
	var out []finding.Finding
	global := false
	nearestOverride := func() *elem {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].override {
				return stack[i]
			}
		}
		return nil
	}
	err := scanXML(path, func(t xml.StartElement) {
		parent := attrValue(t, "parent")
		e := &elem{override: parent == overrideBy || parent == overrideTag}
		stack = append(stack, e)
		if ids := attrValue(t, "relyingPartyIds"); ids != "" {
			e.ids = append(e.ids, relyingPartyIDs(ids)...)
		}
		if parent == "TagCandidate" {
			if o := nearestOverride(); o != nil {
				o.ids = append(o.ids, relyingPartyIDs(attrValue(t, "values"))...)
			}
		}
		for _, a := range t.Attr {
			if a.Value != secCfgCBC {
				continue
			}
			if o := nearestOverride(); o != nil {
				o.cbc = true
			} else {
				global = true
			}
		}
	}, func(xml.EndElement) {
		e := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if e.override && e.cbc {
			ids := strings.Join(e.ids, ", ")
			if ids == "" {
				ids = "(IDs not parsed)"
			}
			out = append(out, encFinding("LOCAL-ENC-003", finding.Info, path,
				"AES-CBC exception for: "+ids,
				"these SPs receive CBC-encrypted assertions; remove the exception once they support AES-GCM"))
		}
	}, nil)
	if global {
		out = append(out, encFinding("LOCAL-ENC-001", finding.Medium, path,
			"AES-CBC configured outside a per-SP override",
			secCfgCBC+" is referenced outside RelyingPartyByName/RelyingPartyByTag and applies to all SPs"))
	}
	return out, err
}

// filterType returns the local part of a MetadataFilter's xsi:type.
func filterType(t xml.StartElement) string {
	typ := attrValue(t, "type")
	if i := strings.LastIndex(typ, ":"); i >= 0 {
		typ = typ[i+1:]
	}
	return typ
}

// algorithmFilterOrder reports MetadataProviders whose Algorithm filter
// comes before their SignatureValidation filter (LOCAL-ENC-004), and
// Algorithm filters that give their entities AES-CBC (LOCAL-ENC-003).
// shortcut: the order rule sees only direct MetadataFilter children, not filters inside a Chaining filter.
func algorithmFilterOrder(path string) ([]finding.Finding, error) {
	type provider struct {
		id    string
		types []string
	}
	var names []string
	var providers []*provider
	var out []finding.Finding

	// State of the Algorithm filter currently open (depth counts nested MetadataFilters).
	algDepth, filterDepth := 0, 0
	var algCBC, inEntity bool
	var entities []string

	err := scanXML(path, func(t xml.StartElement) {
		switch t.Name.Local {
		case "MetadataFilter":
			filterDepth++
			if algDepth == 0 && filterType(t) == "Algorithm" {
				algDepth, algCBC, entities = filterDepth, false, nil
			}
		case "EncryptionMethod":
			if algDepth > 0 && strings.HasSuffix(attrValue(t, "Algorithm"), "-cbc") {
				algCBC = true
			}
		case "Entity":
			inEntity = algDepth > 0
			if inEntity {
				entities = append(entities, "")
			}
		}
		if t.Name.Local == "MetadataFilter" && len(names) > 0 && names[len(names)-1] == "MetadataProvider" && len(providers) > 0 {
			p := providers[len(providers)-1]
			p.types = append(p.types, filterType(t))
		}
		if t.Name.Local == "MetadataProvider" {
			providers = append(providers, &provider{id: attrValue(t, "id")})
		}
		names = append(names, t.Name.Local)
	}, func(t xml.EndElement) {
		names = names[:len(names)-1]
		switch t.Name.Local {
		case "Entity":
			inEntity = false
		case "MetadataFilter":
			if filterDepth == algDepth {
				if algCBC {
					ids := strings.Join(entities, ", ")
					if ids == "" {
						ids = "(no Entity listed)"
					}
					out = append(out, encFinding("LOCAL-ENC-003", finding.Info, path,
						"AES-CBC exception for: "+ids,
						"Algorithm metadata filter assigns AES-CBC to these SPs; remove them once they support AES-GCM"))
				}
				algDepth = 0
			}
			filterDepth--
		}
		if t.Name.Local != "MetadataProvider" {
			return
		}
		p := providers[len(providers)-1]
		providers = providers[:len(providers)-1]
		alg, sig := -1, -1
		for i, typ := range p.types {
			if typ == "Algorithm" && alg < 0 {
				alg = i
			}
			if typ == "SignatureValidation" && sig < 0 {
				sig = i
			}
		}
		if alg >= 0 && sig >= 0 && alg < sig {
			out = append(out, encFinding("LOCAL-ENC-004", finding.Medium, path+" (MetadataProvider "+p.id+")",
				"Algorithm filter runs before signature validation",
				"DFN requires the SignatureValidation filter to be defined before the Algorithm filter"))
		}
	}, func(c xml.CharData) {
		if inEntity && len(entities) > 0 {
			entities[len(entities)-1] += strings.TrimSpace(string(c))
		}
	})
	return out, err
}
