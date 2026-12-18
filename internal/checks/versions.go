package checks

import (
	"archive/zip"
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
)

const (
	refReleaseNotes = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199500367/ReleaseNotes"
	refPlugins      = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199500688/PluginInstallation"
	maxDataAge      = 30 * day
)

// Versions checks the installed IdP version (LOCAL-VER-*).
var Versions = Check{ID: "LOCAL-VER", Run: runVersions}

// Plugins checks installed IdP plugins (LOCAL-PLUG-*).
var Plugins = Check{ID: "LOCAL-PLUG", Run: runPlugins}

func release(t Target) *releasedata.Data {
	if t.Release != nil {
		return t.Release
	}
	return releasedata.Embedded()
}

// installedIdPVersion reads dist/idp.installed.version, falling back to the
// idp-core-<version>.jar name in dist/webapp/WEB-INF/lib.
func installedIdPVersion(idpHome string) (string, error) {
	versionFile := filepath.Join(idpHome, "dist", "idp.installed.version")
	data, err := os.ReadFile(versionFile)
	if err == nil {
		if v := idp.ParseProperties(string(data))["idp.installed.version"]; v != "" {
			return v, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	libDir := filepath.Join(idpHome, "dist", "webapp", "WEB-INF", "lib")
	jars, _ := filepath.Glob(filepath.Join(libDir, "idp-core-*.jar"))
	if len(jars) > 0 {
		return strings.TrimSuffix(strings.TrimPrefix(filepath.Base(jars[0]), "idp-core-"), ".jar"), nil
	}
	return "", fmt.Errorf("cannot determine the IdP version: neither %s nor %s exists", versionFile, filepath.Join(libDir, "idp-core-<version>.jar"))
}

func verFinding(id string, sev finding.Severity, target, title, detail, ref string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: ref}
}

func runVersions(t Target) ([]finding.Finding, error) {
	data := release(t)
	var out []finding.Finding
	if data.Source == "embedded" && !data.Fetched.IsZero() && now().Sub(data.Fetched) > maxDataAge {
		out = append(out, verFinding("LOCAL-VER-004", finding.Info, "release data",
			"Release data from "+data.Fetched.Format("2006-01-02")+" is older than 30 days",
			"run with --fetch-data to check against current Shibboleth version data", refReleaseNotes))
	}

	installed, err := installedIdPVersion(t.IdPHome)
	if err != nil {
		return out, err
	}
	target := "Shibboleth IdP " + installed
	iv, ok := releasedata.ParseVersion(installed)
	if !ok {
		return append(out, verFinding("LOCAL-VER-003", finding.Info, target, "IdP version not recognized",
			"version "+installed+" cannot be compared; check it manually", refReleaseNotes)), nil
	}
	if iv[0] < 5 {
		return append(out, verFinding("LOCAL-VER-001", finding.Critical, target, "IdP major version is end of life",
			"Shibboleth IdP v"+fmt.Sprint(iv[0])+" is end of life and receives no security fixes; upgrade to "+data.IdPCurrent(), refReleaseNotes)), nil
	}
	if !contains(data.IdPVersions(), installed) {
		return append(out, verFinding("LOCAL-VER-003", finding.Info, target, "IdP version not in release data",
			"version "+installed+" is not listed (data from "+data.Fetched.Format("2006-01-02")+"); run with --fetch-data", refReleaseNotes)), nil
	}
	current := data.IdPCurrent()
	if cv, ok := releasedata.ParseVersion(current); ok && releasedata.Compare(iv, cv) < 0 {
		out = append(out, verFinding("LOCAL-VER-002", finding.High, target, "IdP is not on the current release",
			"installed "+installed+", current "+current+"; Shibboleth only supports the current release and older ones usually have open security advisories", refReleaseNotes))
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

type installedPlugin struct{ id, version, jar string }

// installedPlugins finds plugin jars in dist/plugin-webapp/WEB-INF/lib. The
// version is the manifest's Implementation-Version, else plugin.version.
func installedPlugins(idpHome string) ([]installedPlugin, error) {
	jars, err := filepath.Glob(filepath.Join(idpHome, "dist", "plugin-webapp", "WEB-INF", "lib", "*.jar"))
	if err != nil {
		return nil, err
	}
	sort.Strings(jars)
	seen := map[string]bool{}
	var out []installedPlugin
	for _, jar := range jars {
		p, ok, err := readPluginJar(jar)
		if err != nil {
			return out, fmt.Errorf("reading %s: %w", jar, err)
		}
		if ok && !seen[p.id] {
			seen[p.id] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func readPluginJar(jar string) (installedPlugin, bool, error) {
	z, err := zip.OpenReader(jar)
	if err != nil {
		return installedPlugin{}, false, err
	}
	defer z.Close()
	read := func(f *zip.File) (string, error) {
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		return string(b), err
	}
	var props map[string]string
	var manifestVersion string
	for _, f := range z.File {
		switch {
		case f.Name == "plugin.properties" || strings.HasSuffix(f.Name, "/plugin.properties"):
			s, err := read(f)
			if err != nil {
				return installedPlugin{}, false, err
			}
			if p := idp.ParseProperties(s); p["plugin.id"] != "" {
				props = p
			}
		case f.Name == "META-INF/MANIFEST.MF":
			s, err := read(f)
			if err != nil {
				return installedPlugin{}, false, err
			}
			sc := bufio.NewScanner(strings.NewReader(s))
			for sc.Scan() {
				if v, ok := strings.CutPrefix(sc.Text(), "Implementation-Version:"); ok {
					manifestVersion = strings.TrimSpace(v)
				}
			}
		}
	}
	if props == nil {
		return installedPlugin{}, false, nil
	}
	version := manifestVersion
	if version == "" {
		version = props["plugin.version"]
	}
	return installedPlugin{id: props["plugin.id"], version: version, jar: jar}, true, nil
}

func runPlugins(t Target) ([]finding.Finding, error) {
	plugins, err := installedPlugins(t.IdPHome)
	if err != nil {
		return nil, err
	}
	data := release(t)
	idpVersion, idpErr := installedIdPVersion(t.IdPHome) // LOCAL-VER reports this error
	iv, idpOK := releasedata.ParseVersion(idpVersion)
	idpOK = idpOK && idpErr == nil

	var out []finding.Finding
	for _, p := range plugins {
		target := p.id + " " + p.version
		if !contains(data.PluginVersions(p.id), p.version) {
			out = append(out, verFinding("LOCAL-PLUG-004", finding.Info, target, "Plugin not in Shibboleth's plugin index",
				"cannot check "+filepath.Base(p.jar)+" (third-party plugin, or data older than the plugin; try --fetch-data)", refPlugins))
			continue
		}
		current := data.PluginCurrent(p.id)
		switch level := data.PluginSupport(p.id, p.version); {
		case level == "Secadv" || level == "Withdrawn":
			out = append(out, verFinding("LOCAL-PLUG-001", finding.High, target, "Plugin version is marked "+level,
				"Shibboleth marks this version as "+level+"; update to "+current+" (bin/plugin.sh -u "+p.id+")", refPlugins))
		case level == "Current":
		default: // OutOfDate, no level, or an unknown level: never a pass if a newer Current exists
			pv, ok1 := releasedata.ParseVersion(p.version)
			cv, ok2 := releasedata.ParseVersion(current)
			if level == "OutOfDate" || (ok1 && ok2 && releasedata.Compare(pv, cv) < 0) {
				out = append(out, verFinding("LOCAL-PLUG-002", finding.Low, target, "Plugin is out of date",
					"current version is "+current, refPlugins))
			}
		}
		if !idpOK {
			continue
		}
		lo, hi := data.PluginRange(p.id, p.version)
		lv, okLo := releasedata.ParseVersion(lo)
		hv, okHi := releasedata.ParseVersion(hi)
		if (okLo && releasedata.Compare(iv, lv) < 0) || (okHi && releasedata.Compare(iv, hv) >= 0) {
			out = append(out, verFinding("LOCAL-PLUG-003", finding.Medium, target, "Plugin does not support the installed IdP version",
				fmt.Sprintf("supports IdP >= %s and < %s, installed IdP is %s", lo, hi, idpVersion), refPlugins))
		}
	}
	return out, nil
}
