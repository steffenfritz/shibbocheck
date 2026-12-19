// Command release builds the shibbocheck release archives and SHA256SUMS
// reproducibly. CI and scripts/sign-release.sh both run it, so the
// maintainer can rebuild a tag and compare the bytes before signing.
//
// Usage, from the repository root: go run ./tools/release <tag> <outdir>
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"
)

type target struct{ goos, goarch string }

var targets = []target{
	{"linux", "amd64"},
	{"freebsd", "amd64"},
	{"darwin", "arm64"},
	{"windows", "amd64"},
}

// file is one archive entry below the top-level directory.
type file struct {
	name string
	mode int64
	data []byte
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run ./tools/release <tag> <outdir>")
		os.Exit(2)
	}
	if err := release(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func release(tag, outdir string) error {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		return err
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	if _, err := os.Stat(outdir); err == nil {
		return fmt.Errorf("%s already exists", outdir) // no stale files in the upload
	}
	tmp, err := os.MkdirTemp("", "shibbocheck-release")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	// Build and check every target before writing anything: a file in an
	// outdir inside the checkout would make the next build report +dirty.
	type built struct {
		target
		exe   string
		data  []byte
		mtime time.Time
	}
	var bins []built
	for _, t := range targets {
		exe := "shibbocheck"
		if t.goos == "windows" {
			exe += ".exe"
		}
		bin := filepath.Join(tmp, t.goos+"_"+t.goarch, exe)
		if err := build(t, bin); err != nil {
			return err
		}
		mtime, err := checkVersion(bin, tag)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(bin)
		if err != nil {
			return err
		}
		bins = append(bins, built{t, exe, data, mtime})
	}

	if err := os.Mkdir(outdir, 0o755); err != nil {
		return err // must not exist: no stale files in the upload
	}
	sums := map[string][]byte{}
	for _, b := range bins {
		base := fmt.Sprintf("shibbocheck_%s_%s_%s", tag, b.goos, b.goarch)
		files := []file{{b.exe, 0o755, b.data}, {"README.md", 0o644, readme}, {"LICENSE", 0o644, license}}
		var archive []byte
		var err error
		name := base + ".tar.gz"
		if b.goos == "windows" {
			name = base + ".zip"
			archive, err = packZip(base, files, b.mtime)
		} else {
			archive, err = packTarGz(base, files, b.mtime)
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(outdir, name), archive, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(archive)
		sums[name] = sum[:]
	}
	return os.WriteFile(filepath.Join(outdir, "SHA256SUMS"), sumsFile(sums), 0o644)
}

// build sets every variable that changes the output, so user settings cannot leak in.
func build(t target, out string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/shibbocheck")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+t.goos, "GOARCH="+t.goarch,
		"GOAMD64=v1", "GOARM64=v8.0", "GOFLAGS=")
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s/%s: %w", t.goos, t.goarch, err)
	}
	return nil
}

// checkVersion fails unless the binary was built from a clean checkout of tag
// (dirty: "+dirty" suffix, untagged: pseudo-version). It returns the commit time.
func checkVersion(bin, tag string) (time.Time, error) {
	bi, err := buildinfo.ReadFile(bin)
	if err != nil {
		return time.Time{}, err
	}
	if bi.Main.Version != tag {
		return time.Time{}, fmt.Errorf("%s reports version %q, want %q (dirty worktree or tag not on HEAD?)", bin, bi.Main.Version, tag)
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.time" {
			return time.Parse(time.RFC3339, s.Value)
		}
	}
	return time.Time{}, fmt.Errorf("%s has no vcs.time", bin)
}

func packTarGz(base string, files []file, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf) // header without name and mtime
	tw := tar.NewWriter(gz)
	hdr := func(name string, typ byte, mode, size int64) *tar.Header {
		return &tar.Header{Typeflag: typ, Name: name, Mode: mode, Size: size, ModTime: mtime, Format: tar.FormatUSTAR}
	}
	if err := tw.WriteHeader(hdr(base+"/", tar.TypeDir, 0o755, 0)); err != nil {
		return nil, err
	}
	for _, f := range files {
		if err := tw.WriteHeader(hdr(base+"/"+f.name, tar.TypeReg, f.mode, int64(len(f.data)))); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func packZip(base string, files []file, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, mode os.FileMode, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: mtime.UTC()}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = io.Copy(w, bytes.NewReader(data))
		return err
	}
	if err := add(base+"/", os.ModeDir|0o755, nil); err != nil {
		return nil, err
	}
	for _, f := range files {
		if err := add(base+"/"+f.name, os.FileMode(f.mode), f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// sumsFile is the sha256sum format: "<hex>  <name>\n", sorted by name.
func sumsFile(sums map[string][]byte) []byte {
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(&buf, "%x  %s\n", sums[n], n)
	}
	return buf.Bytes()
}
