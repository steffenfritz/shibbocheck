package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"

	"github.com/steffenfritz/shibbocheck/internal/checks"
	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
)

const (
	exitClean    = 0
	exitFindings = 1
	exitError    = 2
)

const usage = `Usage:
  shibbocheck local  --idp-home <dir> [--tsv <file>] [--fetch-data]
                     [--java-home <dir>] [--container-home <dir>]
  shibbocheck remote --url <https-url> [--tsv <file>]
  shibbocheck version

Exit codes: 0 no findings above info, 1 findings, 2 tool error.
`

// help is usage plus the license notice; error output keeps the short usage.
const help = usage + `
shibbocheck Copyright (C) 2026 Steffen Fritz
License AGPL-3.0-or-later <https://www.gnu.org/licenses/agpl-3.0.html>.
This is free software with ABSOLUTELY NO WARRANTY; you may redistribute and
modify it under the license terms. Source: https://github.com/steffenfritz/shibbocheck
`

// run is main without os.Exit, so tests can call it directly.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, help)
		return exitClean
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintln(stdout, "shibbocheck", version())
		return exitClean
	}

	fset := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fset.SetOutput(stderr)
	fset.Usage = func() { fmt.Fprint(stderr, usage) }
	tsvPath := fset.String("tsv", "", "write findings to this TSV file")

	var target checks.Target
	var list []checks.Check
	switch args[0] {
	case "local":
		idpHome := fset.String("idp-home", "", "Shibboleth IdP installation directory")
		fetchData := fset.Bool("fetch-data", false, "download current version and end-of-life data for this run")
		javaHome := fset.String("java-home", "", "Java runtime directory (default: search)")
		containerHome := fset.String("container-home", "", "Tomcat or Jetty home directory (default: search)")
		if code, ok := parse(fset, args[1:], stdout, stderr); !ok {
			return code
		}
		if *idpHome == "" {
			return usageError(stderr, "local: --idp-home is required")
		}
		for _, d := range []struct{ flag, path string }{{"idp-home", *idpHome}, {"java-home", *javaHome}, {"container-home", *containerHome}} {
			if d.path == "" {
				continue
			}
			info, err := os.Stat(d.path)
			if err != nil {
				return usageError(stderr, fmt.Sprintf("local: --%s %q: %v", d.flag, d.path, err))
			}
			if !info.IsDir() {
				return usageError(stderr, fmt.Sprintf("local: --%s %q is not a directory", d.flag, d.path))
			}
		}
		target.IdPHome, target.JavaHome, target.ContainerHome = *idpHome, *javaHome, *containerHome
		target.Release = loadRelease(*fetchData, stderr)
		list = checks.Local
	case "remote":
		rawURL := fset.String("url", "", "IdP base URL (https only)")
		if code, ok := parse(fset, args[1:], stdout, stderr); !ok {
			return code
		}
		if *rawURL == "" {
			return usageError(stderr, "remote: --url is required")
		}
		u, err := url.Parse(*rawURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return usageError(stderr, fmt.Sprintf("remote: --url %q must be an https URL with a host", *rawURL))
		}
		target.URL = u
		list = checks.Remote
	default:
		return usageError(stderr, fmt.Sprintf("unknown subcommand %q", args[0]))
	}

	fs, errs := checks.RunAll(list, target)
	code := finding.ExitCode(fs)
	for _, err := range errs {
		fmt.Fprintf(stderr, "error: %v\n", err)
		code = exitError
	}
	if err := finding.WriteText(stdout, fs, len(list)); err != nil {
		fmt.Fprintf(stderr, "error: writing report: %v\n", err)
		code = exitError
	}
	if *tsvPath != "" {
		if err := writeTSVFile(*tsvPath, fs); err != nil {
			fmt.Fprintf(stderr, "error: writing TSV: %v\n", err)
			code = exitError
		}
	}
	return code
}

// parse parses subcommand flags. ok is false when run must return code.
func parse(fset *flag.FlagSet, args []string, stdout, stderr io.Writer) (code int, ok bool) {
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, help)
			return exitClean, false
		}
		return exitError, false // flag package already printed the error and usage
	}
	if fset.NArg() > 0 {
		return usageError(stderr, fmt.Sprintf("%s: unexpected argument %q", fset.Name(), fset.Arg(0))), false
	}
	return 0, true
}

// version is the module version go build stamps from the git tag.
func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

func usageError(stderr io.Writer, msg string) int {
	fmt.Fprintf(stderr, "error: %s\n\n%s", msg, usage)
	return exitError
}

func writeTSVFile(path string, fs []finding.Finding) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := finding.WriteTSV(f, fs); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// releaseClient is replaced in tests.
var releaseClient *http.Client

// loadRelease returns the embedded release data, or fresh data with fetch.
// A failed fetch falls back to the embedded data with a warning.
func loadRelease(fetch bool, stderr io.Writer) *releasedata.Data {
	data := releasedata.Embedded()
	if fetch {
		if fresh, err := releasedata.Fetch(releaseClient); err != nil {
			fmt.Fprintf(stderr, "warning: --fetch-data failed: %v; using embedded release data\n", err)
		} else {
			data = fresh
		}
	}
	fmt.Fprintf(stderr, "release data: %s, fetched %s\n", data.Source, data.Fetched.Format("2006-01-02"))
	return data
}
