// Package releasedata provides Shibboleth's published IdP and plugin version
// data (the files bin/plugin.sh uses), embedded or freshly downloaded.
package releasedata

//go:generate go run ./gen

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/steffenfritz/shibbocheck/internal/idp"
)

//go:embed data/idp-versions.properties
var embeddedIdP []byte

//go:embed data/plugins.properties
var embeddedPlugins []byte

//go:embed data/fetched.txt
var embeddedFetched string

// BaseURL is where Shibboleth publishes idp-versions.properties and plugins.properties.
var BaseURL = "https://shibboleth.net/downloads/identity-provider/plugins/"

const (
	IdPFile     = "idp-versions.properties"
	PluginsFile = "plugins.properties"
	maxSize     = 1 << 20
)

// Data is one consistent set of IdP and plugin version data.
type Data struct {
	IdP, Plugins map[string]string
	Source       string // "embedded" or the base URL it was downloaded from
	Fetched      time.Time
}

// Raw holds the two files as downloaded.
type Raw struct{ IdP, Plugins []byte }

// Parse validates and parses the two files.
func Parse(r Raw) (*Data, error) {
	d := &Data{IdP: idp.ParseProperties(string(r.IdP)), Plugins: idp.ParseProperties(string(r.Plugins))}
	if strings.TrimSpace(d.IdP["net.shibboleth.idp.versions"]) == "" {
		return nil, errors.New(IdPFile + ": missing net.shibboleth.idp.versions")
	}
	ok := false
	for k := range d.Plugins {
		if strings.HasSuffix(k, ".versions") {
			ok = true
			break
		}
	}
	if !ok {
		return nil, errors.New(PluginsFile + ": no plugin versions found")
	}
	return d, nil
}

// Embedded returns the snapshot compiled into the binary.
func Embedded() *Data {
	d, err := Parse(Raw{embeddedIdP, embeddedPlugins})
	if err != nil {
		panic("embedded release data invalid: " + err.Error()) // guarded by tests
	}
	d.Source = "embedded"
	d.Fetched, _ = time.Parse("2006-01-02", strings.TrimSpace(embeddedFetched))
	return d
}

// Download fetches both files from BaseURL over HTTPS. client may be nil.
func Download(client *http.Client) (Raw, error) {
	c := &http.Client{}
	if client != nil {
		*c = *client
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-HTTPS %s", req.URL)
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
	get := func(name string) ([]byte, error) {
		if !strings.HasPrefix(BaseURL, "https://") {
			return nil, fmt.Errorf("refusing non-HTTPS release data URL %s", BaseURL)
		}
		resp, err := c.Get(BaseURL + name)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: HTTP %d", name, resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(body) > maxSize {
			return nil, fmt.Errorf("%s: larger than %d bytes", name, maxSize)
		}
		return body, nil
	}
	var r Raw
	var err error
	if r.IdP, err = get(IdPFile); err != nil {
		return Raw{}, err
	}
	if r.Plugins, err = get(PluginsFile); err != nil {
		return Raw{}, err
	}
	return r, nil
}

// Fetch downloads, validates and parses current data.
func Fetch(client *http.Client) (*Data, error) {
	r, err := Download(client)
	if err != nil {
		return nil, err
	}
	d, err := Parse(r)
	if err != nil {
		return nil, err
	}
	d.Source = BaseURL
	d.Fetched = time.Now()
	return d, nil
}

// ParseVersion splits "5.2.3" (any "-suffix" cut off) into numbers.
func ParseVersion(s string) ([]int, bool) {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "-")
	if s == "" {
		return nil, false
	}
	var out []int
	for _, p := range strings.Split(s, ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// Compare returns -1, 0 or 1; missing parts count as 0. Both must parse.
func Compare(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// newest returns the highest version in vs whose level(v) is "Current",
// or else the highest parsable version.
func newest(vs []string, level func(string) string) string {
	var best, bestCurrent string
	var bv, bc []int
	for _, v := range vs {
		p, ok := ParseVersion(v)
		if !ok {
			continue
		}
		if best == "" || Compare(p, bv) > 0 {
			best, bv = v, p
		}
		if level(v) == "Current" && (bestCurrent == "" || Compare(p, bc) > 0) {
			bestCurrent, bc = v, p
		}
	}
	if bestCurrent != "" {
		return bestCurrent
	}
	return best
}

func (d *Data) IdPVersions() []string { return strings.Fields(d.IdP["net.shibboleth.idp.versions"]) }

func (d *Data) IdPSupport(v string) string { return d.IdP["net.shibboleth.idp.supportLevel."+v] }

// IdPCurrent is the newest IdP version with support level Current.
func (d *Data) IdPCurrent() string { return newest(d.IdPVersions(), d.IdPSupport) }

func (d *Data) PluginVersions(id string) []string { return strings.Fields(d.Plugins[id+".versions"]) }

func (d *Data) PluginSupport(id, v string) string { return d.Plugins[id+".supportLevel."+v] }

// PluginRange returns the supported IdP range [min, max) of a plugin version.
func (d *Data) PluginRange(id, v string) (min, max string) {
	return d.Plugins[id+".idpVersionMin."+v], d.Plugins[id+".idpVersionMax."+v]
}

// PluginCurrent is the newest plugin version with support level Current.
func (d *Data) PluginCurrent(id string) string {
	return newest(d.PluginVersions(id), func(v string) string { return d.PluginSupport(id, v) })
}

// Regenerate downloads and validates fresh data and writes it into dir
// (the package's data directory). Existing files stay untouched on any error.
func Regenerate(dir string) error {
	raw, err := Download(nil)
	if err == nil {
		_, err = Parse(raw)
	}
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		IdPFile:       raw.IdP,
		PluginsFile:   raw.Plugins,
		"fetched.txt": []byte(time.Now().UTC().Format("2006-01-02") + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
