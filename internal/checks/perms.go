package checks

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const refDFNCerts = "https://doku.tid.dfn.de/de:shibidp:config-zertifikate"

// Perms checks file permissions of IdP secrets (LOCAL-PERM-*).
var Perms = Check{ID: "LOCAL-PERM", Run: runPerms}

// permTarget is a file or directory the permission rules apply to.
type permTarget struct {
	path  string
	isKey bool // configured private key: DFN reference layout applies
	isDir bool
}

// permTargets lists the configured private keys, credentials/, its non-public
// files and credentials.xml if it holds a key password. Paths are deduplicated.
func permTargets(idpHome string) ([]permTarget, error) {
	creds, err := idp.Credentials(idpHome)
	if err != nil {
		return nil, err
	}
	_, hasPassword, err := idp.KeyPasswords(idpHome)
	if err != nil {
		return nil, err
	}

	var targets []permTarget
	seen := map[string]int{}
	add := func(t permTarget) {
		t.path = filepath.Clean(t.path)
		if i, ok := seen[t.path]; ok {
			targets[i].isKey = targets[i].isKey || t.isKey
			return
		}
		seen[t.path] = len(targets)
		targets = append(targets, t)
	}

	for _, c := range creds {
		add(permTarget{path: c.KeyPath, isKey: true})
	}
	credDir := filepath.Join(idpHome, "credentials")
	add(permTarget{path: credDir, isDir: true})
	entries, err := os.ReadDir(credDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(credDir, name)
		if !e.Type().IsRegular() || strings.HasSuffix(name, ".crt") || name == "sealer.kver" || certificatesOnly(path) {
			continue
		}
		add(permTarget{path: path})
	}
	if hasPassword {
		add(permTarget{path: filepath.Join(idpHome, "conf", "credentials.xml")})
	}
	return targets, nil
}

// certificatesOnly reports whether path is PEM whose blocks are all
// certificates, i.e. a public file. Unreadable or non-PEM files are not.
func certificatesOnly(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	found := false
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return found
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		found = true
	}
}

func permFinding(id string, sev finding.Severity, target, title, detail string) finding.Finding {
	return finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: refDFNCerts}
}
