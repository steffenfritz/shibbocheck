// Package checks holds the lists of local and remote checks and runs them.
package checks

import (
	"fmt"
	"net/url"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/releasedata"
)

// Target is the input for all checks; each check uses the field of its mode.
type Target struct {
	IdPHome string
	// JavaHome and ContainerHome override the runtime search; empty means search.
	JavaHome, ContainerHome string
	URL                     *url.URL
	Release                 *releasedata.Data // nil means the embedded snapshot
}

// Check is one named check. Run returns an error only if the check could not
// run; problems found on the IdP are reported as findings.
type Check struct {
	ID  string
	Run func(Target) ([]finding.Finding, error)
}

// Local and Remote list the checks per mode, in execution order.
var (
	Local  = []Check{Versions, Plugins, Perms, Certs, Logging, Encryption, Metadata, AccessControl, LDAP, Runtime}
	Remote = []Check{RemoteTLS, RemoteHTTP, RemoteMetadata}
)

// RunAll runs every check, continuing after errors, and returns all findings
// plus one error per failed check.
func RunAll(cs []Check, t Target) ([]finding.Finding, []error) {
	var fs []finding.Finding
	var errs []error
	for _, c := range cs {
		got, err := c.Run(t)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.ID, err))
		}
		fs = append(fs, got...)
	}
	return fs, errs
}
