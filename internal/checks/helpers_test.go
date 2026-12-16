package checks

import "github.com/steffenfritz/shibbocheck/internal/finding"

// ids returns rule ID -> targets for the findings.
func ids(fs []finding.Finding) map[string][]string {
	m := map[string][]string{}
	for _, f := range fs {
		m[f.CheckID] = append(m[f.CheckID], f.Target)
	}
	return m
}
