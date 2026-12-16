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

// LogLevels resolves conf/logback.xml like logback for the subset Shibboleth
// uses: <variable file>, <variable name value>, <logger name level>, <root level>
// and ${name} / ${name:-default} substitution. levels maps logger name to its
// upper-case level; the root logger is "". vars holds the resolved variables.
// shortcut: no <include>, <if>, system properties or logger hierarchy; add if real configs need them.
func LogLevels(idpHome string) (levels, vars map[string]string, err error) {
	path := filepath.Join(idpHome, "conf", "logback.xml")
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", path, err)
	}
	defer f.Close()

	levels = map[string]string{}
	vars = map[string]string{"idp.home": idpHome}
	attr := func(t xml.StartElement, name string) (string, bool) {
		for _, a := range t.Attr {
			if a.Name.Local == name {
				return a.Value, true
			}
		}
		return "", false
	}

	dec := xml.NewDecoder(f)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		t, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch t.Name.Local {
		case "variable", "property":
			if file, ok := attr(t, "file"); ok {
				data, err := os.ReadFile(filepath.FromSlash(subst(file, vars)))
				if errors.Is(err, fs.ErrNotExist) {
					continue // logback ignores a missing variable file
				}
				if err != nil {
					return nil, nil, err
				}
				for k, v := range ParseProperties(string(data)) {
					vars[k] = v
				}
				continue
			}
			name, _ := attr(t, "name")
			value, _ := attr(t, "value")
			if name != "" {
				vars[name] = subst(value, vars)
			}
		case "logger":
			name, _ := attr(t, "name")
			if level, ok := attr(t, "level"); ok && name != "" {
				levels[name] = strings.ToUpper(strings.TrimSpace(subst(level, vars)))
			}
		case "root":
			if level, ok := attr(t, "level"); ok {
				levels[""] = strings.ToUpper(strings.TrimSpace(subst(level, vars)))
			}
		}
	}
	return levels, vars, nil
}

// subst replaces ${name} and ${name:-default}, with nested defaults.
// An undefined variable without default is left as is.
func subst(s string, vars map[string]string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		depth, j := 0, i
		for ; j < len(s); j++ {
			if strings.HasPrefix(s[j:], "${") {
				depth++
				j++
			} else if s[j] == '}' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if j >= len(s) { // unbalanced: keep the rest literally
			b.WriteString(s[i:])
			return b.String()
		}
		expr := s[i+2 : j]
		name, def, hasDef := strings.Cut(expr, ":-")
		if v, ok := vars[name]; ok {
			b.WriteString(v)
		} else if hasDef {
			b.WriteString(subst(def, vars))
		} else {
			b.WriteString(s[i : j+1])
		}
		s = s[j+1:]
	}
}
