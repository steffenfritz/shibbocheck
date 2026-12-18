package checks

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
)

const refSysReq = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199511079"

// Runtime checks the Java runtime and servlet container (LOCAL-RT-*).
var Runtime = Check{ID: "LOCAL-RT", Run: runRuntime}

// javaCandidates and containerCandidates list where to search without a flag;
// variables so tests do not pick up the machine's own Java or Tomcat.
var (
	javaCandidates = func() []string {
		c := []string{os.Getenv("JAVA_HOME")}
		if bin, err := filepath.EvalSymlinks("/etc/alternatives/java"); err == nil {
			c = append(c, filepath.Dir(filepath.Dir(bin)))
		}
		return append(c, "/usr/lib/jvm/default-java")
	}
	containerCandidates = func() []string {
		c := []string{os.Getenv("CATALINA_HOME"), os.Getenv("JETTY_HOME"), "/usr/share/tomcat11", "/usr/share/tomcat10", "/usr/share/jetty12"}
		for _, g := range []string{"/opt/tomcat*", "/opt/jetty*"} {
			m, _ := filepath.Glob(g) // sorted
			c = append(c, m...)
		}
		return c
	}
)

func rtFinding(id string, sev finding.Severity, target, title, detail, ref string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: ref}
}

// search returns flag, or on non-Windows the candidates; Windows installs are
// not auto-detected (shortcut: upgrade once the MSI layout is verified).
func search(flag string, candidates func() []string) []string {
	if flag != "" {
		return []string{flag}
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	return candidates()
}

// javaVersion reads JAVA_VERSION from home/release.
func javaVersion(home string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(home, "release"))
	if err != nil {
		return "", false
	}
	v := strings.Trim(idp.ParseProperties(string(data))["JAVA_VERSION"], `"`)
	return v, v != ""
}

// javaMajor returns 8 for "1.8.0_392", 17 for "17.0.13".
func javaMajor(v string) (int, bool) {
	parts := strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' })
	if len(parts) == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(parts[0])
	if n == 1 && len(parts) > 1 {
		n, err = strconv.Atoi(parts[1])
	}
	return n, err == nil
}

func isLTS(major int) bool { return major >= 17 && (major-17)%4 == 0 }

// containerVersion identifies Tomcat (lib/catalina.jar) or Jetty (lib/jetty-server-<v>.jar).
func containerVersion(home string) (kind, version string, ok bool) {
	if v, err := tomcatVersion(filepath.Join(home, "lib", "catalina.jar")); err == nil && v != "" {
		return "tomcat", v, true
	}
	jars, _ := filepath.Glob(filepath.Join(home, "lib", "jetty-server-*.jar"))
	if len(jars) > 0 {
		return "jetty", strings.TrimSuffix(strings.TrimPrefix(filepath.Base(jars[0]), "jetty-server-"), ".jar"), true
	}
	return "", "", false
}

func tomcatVersion(jar string) (string, error) {
	r, err := zip.OpenReader(jar)
	if err != nil {
		return "", err
	}
	defer r.Close()
	f, err := r.Open("org/apache/catalina/util/ServerInfo.properties")
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<16))
	if err != nil {
		return "", err
	}
	v := idp.ParseProperties(string(data))["server.number"]
	if p := strings.Split(v, "."); len(p) == 4 {
		v = strings.Join(p[:3], ".") // 10.1.34.0 -> 10.1.34
	}
	return v, nil
}

func runRuntime(t Target) ([]finding.Finding, error) {
	var out []finding.Finding
	out = append(out, checkJava(t)...)
	out = append(out, checkContainer(t)...)
	return out, nil
}

func checkJava(t Target) []finding.Finding {
	for _, home := range search(t.JavaHome, javaCandidates) {
		if home == "" {
			continue
		}
		v, ok := javaVersion(home)
		if !ok {
			continue
		}
		target := filepath.Join(home, "release")
		major, ok := javaMajor(v)
		switch {
		case !ok:
			return []finding.Finding{rtFinding("LOCAL-RT-007", finding.Info, target, "Java version not evaluated: "+v, "JAVA_VERSION could not be parsed", refSysReq)}
		case major < 17:
			return []finding.Finding{rtFinding("LOCAL-RT-001", finding.High, target, "Java "+v+" is too old for IdP 5",
				"IdP 5 requires Java 17 or later; use a supported LTS release (17, 21, 25)", refSysReq)}
		case !isLTS(major):
			return []finding.Finding{rtFinding("LOCAL-RT-002", finding.Medium, target, "Java "+v+" is not an LTS release",
				"non-LTS Java releases get updates for only six months; use an LTS release (17, 21, 25)", refSysReq)}
		}
		return nil
	}
	return []finding.Finding{rtFinding("LOCAL-RT-007", finding.Info, "Java runtime", "Java runtime not checked",
		"no Java runtime with a release file found; pass --java-home", refSysReq)}
}

func findCycle(cycles []releasedata.Cycle, v []int) (releasedata.Cycle, bool) {
	names := []string{}
	if len(v) >= 2 {
		names = append(names, fmt.Sprintf("%d.%d", v[0], v[1]))
	}
	names = append(names, strconv.Itoa(v[0]))
	for _, n := range names {
		for _, c := range cycles {
			if c.Name == n {
				return c, true
			}
		}
	}
	return releasedata.Cycle{}, false
}

func checkContainer(t Target) []finding.Finding {
	for _, home := range search(t.ContainerHome, containerCandidates) {
		if home == "" {
			continue
		}
		kind, ver, ok := containerVersion(home)
		if !ok {
			continue
		}
		return containerRules(t, home, kind, ver)
	}
	return []finding.Finding{rtFinding("LOCAL-RT-007", finding.Info, "servlet container", "Servlet container not checked",
		"no Tomcat (lib/catalina.jar) or Jetty (lib/jetty-server-*.jar) found; pass --container-home", refSysReq)}
}

func containerRules(t Target, home, kind, ver string) []finding.Finding {
	name := map[string]string{"tomcat": "Tomcat", "jetty": "Jetty"}[kind]
	eolRef := map[string]string{"tomcat": "https://endoflife.date/tomcat", "jetty": "https://endoflife.date/eclipse-jetty"}[kind]
	label := name + " " + ver
	var out []finding.Finding
	if strings.HasPrefix(filepath.ToSlash(home), "/usr/share/") {
		out = append(out, rtFinding("LOCAL-RT-006", finding.Info, home, label+" is an OS package",
			"Shibboleth does not officially support OS-packaged containers; the package may backport fixes without changing the version", refSysReq))
	}
	v, ok := releasedata.ParseVersion(strings.SplitN(ver, ".v", 2)[0]) // Jetty 9.4 style 9.4.58.v20250814
	if !ok {
		return append(out, rtFinding("LOCAL-RT-007", finding.Info, home, label+" not evaluated", "version could not be parsed", eolRef))
	}

	if idpVer, err := installedIdPVersion(t.IdPHome); err == nil {
		if iv, ok := releasedata.ParseVersion(idpVer); ok {
			newIdP := releasedata.Compare(iv, []int{5, 2}) >= 0
			var need string
			switch {
			case newIdP && kind == "tomcat" && v[0] < 11, newIdP && kind == "jetty" && releasedata.Compare(v, []int{12, 1}) < 0:
				need = "IdP " + idpVer + " requires Servlet 6.1: Tomcat 11+ or Jetty 12.1+"
			case !newIdP && kind == "tomcat" && v[0] >= 11:
				need = "IdP " + idpVer + " supports Servlet 5.0 containers such as Tomcat 10.1, apparently not Tomcat 11; upgrade the IdP or use Jetty"
			}
			if need != "" {
				out = append(out, rtFinding("LOCAL-RT-004", finding.Medium, home, label+" does not match the IdP's container requirements", need, refSysReq))
			}
		}
	}

	c, ok := findCycle(release(t).EOL[kind], v)
	if !ok {
		return append(out, rtFinding("LOCAL-RT-007", finding.Info, home, label+" not evaluated", "release cycle not found in the end-of-life data", eolRef))
	}
	if c.EOL != "" && c.EOL <= now().Format("2006-01-02") {
		when := "on " + c.EOL
		if c.EOL == "0001-01-01" {
			when = "already"
		}
		out = append(out, rtFinding("LOCAL-RT-003", finding.High, home, label+" is end of life",
			name+" "+c.Name+" reached end of life "+when+" and gets no security fixes; upgrade to a supported release", eolRef))
	}
	if lv, ok := releasedata.ParseVersion(strings.SplitN(c.Latest, ".v", 2)[0]); ok && releasedata.Compare(v, lv) < 0 {
		out = append(out, rtFinding("LOCAL-RT-005", finding.Low, home, label+" is not the latest "+c.Name+" release ("+c.Latest+")",
			"newer patch releases contain security fixes; update to "+c.Latest, eolRef))
	}
	return out
}
