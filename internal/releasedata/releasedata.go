// Package releasedata provides Shibboleth's published IdP and plugin version
// data (the files bin/plugin.sh uses) and endoflife.date's Tomcat and Jetty
// release cycles, embedded or freshly downloaded.
package releasedata

//go:generate go run ./gen

import (
	_ "embed"
	"encoding/json"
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

//go:embed data/tomcat.json
var embeddedTomcat []byte

//go:embed data/eclipse-jetty.json
var embeddedJetty []byte

//go:embed data/fetched.txt
var embeddedFetched string

// BaseURL is where Shibboleth publishes idp-versions.properties and plugins.properties.
var BaseURL = "https://shibboleth.net/downloads/identity-provider/plugins/"

// EOLBaseURL is endoflife.date's API, serving TomcatFile and JettyFile.
var EOLBaseURL = "https://endoflife.date/api/"

const (
	IdPFile     = "idp-versions.properties"
	PluginsFile = "plugins.properties"
	TomcatFile  = "tomcat.json"
	JettyFile   = "eclipse-jetty.json"
	maxSize     = 1 << 20
)

// Data is one consistent set of IdP, plugin and container release data.
type Data struct {
	IdP, Plugins map[string]string
	EOL          map[string][]Cycle // "tomcat" and "jetty"
	Source       string             // "embedded" or the base URL it was downloaded from
	Fetched      time.Time
}

// Cycle is one endoflife.date release cycle; EOL is "" while supported.
type Cycle struct{ Name, EOL, Latest string }

// Raw holds the four files as downloaded.
type Raw struct{ IdP, Plugins, Tomcat, Jetty []byte }

// parseCycles reads an endoflife.date product array; eol is false or a date.
func parseCycles(name string, data []byte) ([]Cycle, error) {
	var in []struct {
		Cycle  string          `json:"cycle"`
		EOL    json.RawMessage `json:"eol"`
		Latest string          `json:"latest"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(in) == 0 {
		return nil, errors.New(name + ": no release cycles")
	}
	out := make([]Cycle, 0, len(in))
	for _, c := range in {
		var eol string
		if json.Unmarshal(c.EOL, &eol) != nil {
			var b bool
			if err := json.Unmarshal(c.EOL, &b); err != nil {
				return nil, fmt.Errorf("%s: cycle %s: eol is neither date nor boolean", name, c.Cycle)
			}
			if b {
				eol = "0001-01-01" // eol: true without a date means already ended
			}
		}
		if c.Cycle == "" {
			return nil, errors.New(name + ": cycle without name")
		}
		out = append(out, Cycle{Name: c.Cycle, EOL: eol, Latest: c.Latest})
	}
	return out, nil
}

// Parse validates and parses the four files.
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
	tomcat, err := parseCycles(TomcatFile, r.Tomcat)
	if err != nil {
		return nil, err
	}
	jetty, err := parseCycles(JettyFile, r.Jetty)
	if err != nil {
		return nil, err
	}
	d.EOL = map[string][]Cycle{"tomcat": tomcat, "jetty": jetty}
	return d, nil
}

// Embedded returns the snapshot compiled into the binary.
func Embedded() *Data {
	d, err := Parse(Raw{embeddedIdP, embeddedPlugins, embeddedTomcat, embeddedJetty})
	if err != nil {
		panic("embedded release data invalid: " + err.Error()) // guarded by tests
	}
	d.Source = "embedded"
	d.Fetched, _ = time.Parse("2006-01-02", strings.TrimSpace(embeddedFetched))
	return d
}

// Download fetches the Shibboleth files from BaseURL and the endoflife.date
// files from EOLBaseURL over HTTPS. client may be nil.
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
	get := func(base, name string) ([]byte, error) {
		if !strings.HasPrefix(base, "https://") {
			return nil, fmt.Errorf("refusing non-HTTPS release data URL %s", base)
		}
		resp, err := c.Get(base + name)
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
	for _, f := range []struct {
		dst        *[]byte
		base, name string
	}{{&r.IdP, BaseURL, IdPFile}, {&r.Plugins, BaseURL, PluginsFile}, {&r.Tomcat, EOLBaseURL, TomcatFile}, {&r.Jetty, EOLBaseURL, JettyFile}} {
		if *f.dst, err = get(f.base, f.name); err != nil {
			return Raw{}, err
		}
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
	d.Source = BaseURL + " + " + EOLBaseURL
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
		TomcatFile:    raw.Tomcat,
		JettyFile:     raw.Jetty,
		"fetched.txt": []byte(time.Now().UTC().Format("2006-01-02") + "\n"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
