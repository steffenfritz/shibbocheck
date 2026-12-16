// Package idp reads the parts of a Shibboleth IdP configuration the checks need.
package idp

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ParseProperties parses Java-style properties: "key=value" or "key: value",
// "#" and "!" comments, and trailing-backslash line continuation.
// shortcut: no unicode escapes and no whitespace-only separator; add if a real config needs them.
func ParseProperties(data string) map[string]string {
	props := map[string]string{}
	var cont string
	for _, line := range strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n") {
		line = strings.TrimLeft(line, " \t")
		if cont != "" {
			line = cont + line
			cont = ""
		} else if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		if strings.HasSuffix(line, `\`) && !strings.HasSuffix(line, `\\`) {
			cont = strings.TrimSuffix(line, `\`)
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i < 0 {
			continue
		}
		props[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
	}
	if cont != "" {
		i := strings.IndexAny(cont, "=:")
		if i >= 0 {
			props[strings.TrimSpace(cont[:i])] = strings.TrimSpace(cont[i+1:])
		}
	}
	return props
}

// LoadProperties loads conf/idp.properties, then idp.additionalProperties, then,
// if idp.searchForProperties is true, all other conf/**/*.properties in lexical
// order. The first definition of a key wins.
// shortcut: search scope (conf/**) and first-wins are assumptions, the Shibboleth docs
// do not specify them; revisit when the IdP source or a real install shows otherwise.
func LoadProperties(idpHome string) (map[string]string, error) {
	main := filepath.Join(idpHome, "conf", "idp.properties")
	data, err := os.ReadFile(main)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", main, err)
	}
	merged := ParseProperties(string(data))
	loaded := map[string]bool{filepath.Clean(main): true}
	merge := func(path string) error {
		path = filepath.Clean(path)
		if loaded[path] {
			return nil
		}
		loaded[path] = true
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", path, err)
		}
		for k, v := range ParseProperties(string(data)) {
			if _, ok := merged[k]; !ok {
				merged[k] = v
			}
		}
		return nil
	}

	for _, p := range strings.Split(merged["idp.additionalProperties"], ",") {
		if p = strings.TrimSpace(p); p != "" {
			if err := merge(filepath.Join(idpHome, filepath.FromSlash(p))); err != nil {
				return nil, err
			}
		}
	}
	if strings.EqualFold(merged["idp.searchForProperties"], "true") {
		err := filepath.WalkDir(filepath.Join(idpHome, "conf"), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".properties") {
				return merge(path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return merged, nil
}

// Credential is one configured key/certificate pair.
type Credential struct {
	Name     string // "signing", "encryption" or "encryption.2"
	KeyProp  string // e.g. "idp.signing.key"
	KeyPath  string
	CertPath string
}

// Credentials returns the configured SAML credentials, falling back to the
// IdP 5 defaults. encryption.2 is included only when configured.
func Credentials(idpHome string) ([]Credential, error) {
	props, err := LoadProperties(idpHome)
	if err != nil {
		return nil, err
	}
	var creds []Credential
	for _, c := range []struct{ name, keyProp, certProp, def string }{
		{"signing", "idp.signing.key", "idp.signing.cert", "idp-signing"},
		{"encryption", "idp.encryption.key", "idp.encryption.cert", "idp-encryption"},
		{"encryption.2", "idp.encryption.key.2", "idp.encryption.cert.2", ""},
	} {
		keyProp, certProp := c.keyProp, c.certProp
		key, cert := props[keyProp], props[certProp]
		if c.def == "" && key == "" && cert == "" {
			continue
		}
		if key == "" {
			key = "%{idp.home}/credentials/" + c.def + ".key"
		}
		if cert == "" {
			cert = "%{idp.home}/credentials/" + c.def + ".crt"
		}
		keyPath, err := ResolvePath(idpHome, keyProp, key)
		if err != nil {
			return nil, err
		}
		certPath, err := ResolvePath(idpHome, certProp, cert)
		if err != nil {
			return nil, err
		}
		creds = append(creds, Credential{Name: c.name, KeyProp: keyProp, KeyPath: keyPath, CertPath: certPath})
	}
	return creds, nil
}

// ResolvePath replaces %{idp.home}; any other placeholder is an error naming prop.
// Relative paths are taken relative to the IdP home.
func ResolvePath(idpHome, prop, value string) (string, error) {
	v := strings.ReplaceAll(value, "%{idp.home}", idpHome)
	if strings.Contains(v, "%{") {
		return "", fmt.Errorf("%s: cannot resolve placeholder in %q", prop, value)
	}
	p := filepath.FromSlash(v)
	if !filepath.IsAbs(p) {
		p = filepath.Join(idpHome, p)
	}
	return filepath.Clean(p), nil
}

// KeyPasswords scans conf/credentials.xml. refs holds the private key
// references (as written, e.g. "%{idp.signing.key}") of beans that set a
// non-empty privateKeyPassword; anyPassword reports whether any element sets one.
// A missing credentials.xml yields no passwords and no error.
func KeyPasswords(idpHome string) (refs []string, anyPassword bool, err error) {
	path := filepath.Join(idpHome, "conf", "credentials.xml")
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", path, err)
	}
	defer f.Close()

	type bean struct{ ref, pw string }
	var stack []*bean
	set := func(b *bean, name, value string) {
		switch name {
		case "privateKeyResource", "privateKey":
			b.ref = value
		case "privateKeyPassword":
			b.pw = value
		}
	}
	dec := xml.NewDecoder(f)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, fmt.Errorf("parsing %s: %w", path, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			b := &bean{}
			var propName, propValue string
			for _, a := range t.Attr {
				set(b, a.Name.Local, a.Value)
				if t.Name.Local == "property" && a.Name.Local == "name" {
					propName = a.Value
				}
				if t.Name.Local == "property" && a.Name.Local == "value" {
					propValue = a.Value
				}
			}
			// <property name="privateKeyPassword" value="..."/> belongs to the enclosing bean.
			if propName != "" && len(stack) > 0 {
				set(stack[len(stack)-1], propName, propValue)
			}
			stack = append(stack, b)
		case xml.EndElement:
			b := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if b.pw != "" {
				anyPassword = true
				if b.ref != "" {
					refs = append(refs, b.ref)
				}
			}
		}
	}
	return refs, anyPassword, nil
}

// HasPassword reports whether one of refs points to the credential's key,
// either by its property placeholder or by its resolved path.
func HasPassword(idpHome string, c Credential, refs []string) bool {
	for _, r := range refs {
		if r == "%{"+c.KeyProp+"}" {
			return true
		}
		if p, err := ResolvePath(idpHome, c.KeyProp, r); err == nil && p == c.KeyPath {
			return true
		}
	}
	return false
}
