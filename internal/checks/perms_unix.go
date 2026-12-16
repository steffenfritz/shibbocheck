//go:build !windows

package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/steffenfritz/shibbocheck/internal/finding"
)

func runPerms(t Target) ([]finding.Finding, error) {
	targets, err := permTargets(t.IdPHome)
	if err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, pt := range targets {
		info, err := os.Stat(pt.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return out, err
		}
		mode := info.Mode().Perm()
		high := false
		if !pt.isDir && mode&0o004 != 0 {
			high = true
			out = append(out, permFinding("LOCAL-PERM-001", finding.High, pt.path,
				"Secret file is readable by other users",
				fmt.Sprintf("mode %04o; remove read access for others (chmod o-r)", mode)))
		}
		if mode&0o022 != 0 {
			high = true
			out = append(out, permFinding("LOCAL-PERM-002", finding.High, pt.path,
				"Secret file or directory is writable by group or others",
				fmt.Sprintf("mode %04o; remove write access for group and others (chmod go-w)", mode)))
		}
		if pt.isKey && !high {
			uid := -1
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				uid = int(st.Uid)
			}
			if uid != 0 || mode != 0o640 {
				out = append(out, permFinding("LOCAL-PERM-003", finding.Info, pt.path,
					"Private key differs from the DFN example root:ssl-cert 0640",
					fmt.Sprintf("owner uid %d, mode %04o; not a problem as long as only root and the IdP user can read it", uid, mode)))
			}
		}
	}
	return out, nil
}
