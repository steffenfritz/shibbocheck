//go:build windows

package checks

import "github.com/steffenfritz/shibbocheck/internal/finding"

// shortcut: Windows ACLs are not evaluated (needs golang.org/x/sys/windows); add when Windows IdPs need it.
func runPerms(t Target) ([]finding.Finding, error) {
	return []finding.Finding{permFinding("LOCAL-PERM-004", finding.Info, t.IdPHome,
		"File permissions not tested on Windows",
		"Windows ACLs are not evaluated; check access to the private keys and credentials\\ manually")}, nil
}
