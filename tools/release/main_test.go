package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	mtime = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	input = []file{{"shibbocheck", 0o755, []byte("bin")}, {"README.md", 0o644, []byte("readme")}, {"LICENSE", 0o644, []byte("license")}}
)

func TestTarGzReproducibleAndLayout(t *testing.T) {
	a, err := packTarGz("shibbocheck_v1.0.0_linux_amd64", input, mtime)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := packTarGz("shibbocheck_v1.0.0_linux_amd64", input, mtime)
	if !bytes.Equal(a, b) {
		t.Fatal("two packs of the same input differ")
	}
	gz, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	if gz.Name != "" || !gz.ModTime.IsZero() {
		t.Errorf("gzip header leaks name %q or mtime %v", gz.Name, gz.ModTime)
	}
	tr := tar.NewReader(gz)
	want := []struct {
		name string
		mode int64
	}{{"shibbocheck_v1.0.0_linux_amd64/", 0o755}, {"shibbocheck_v1.0.0_linux_amd64/shibbocheck", 0o755}, {"shibbocheck_v1.0.0_linux_amd64/README.md", 0o644}, {"shibbocheck_v1.0.0_linux_amd64/LICENSE", 0o644}}
	for _, w := range want {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("want %s: %v", w.name, err)
		}
		if h.Name != w.name || h.Mode != w.mode || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || !h.ModTime.Equal(mtime) {
			t.Errorf("entry %+v, want %s mode %o", h, w.name, w.mode)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("extra entries: %v", err)
	}
}

func TestZipReproducibleAndLayout(t *testing.T) {
	win := []file{{"shibbocheck.exe", 0o755, []byte("bin")}, input[1], input[2]}
	a, err := packZip("shibbocheck_v1.0.0_windows_amd64", win, mtime)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := packZip("shibbocheck_v1.0.0_windows_amd64", win, mtime)
	if !bytes.Equal(a, b) {
		t.Fatal("two packs of the same input differ")
	}
	zr, err := zip.NewReader(bytes.NewReader(a), int64(len(a)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		if !f.Modified.Equal(mtime) {
			t.Errorf("%s: mtime %v", f.Name, f.Modified)
		}
	}
	want := "[shibbocheck_v1.0.0_windows_amd64/ shibbocheck_v1.0.0_windows_amd64/shibbocheck.exe shibbocheck_v1.0.0_windows_amd64/README.md shibbocheck_v1.0.0_windows_amd64/LICENSE]"
	if got := fmt.Sprint(names); got != want {
		t.Errorf("entries %s, want %s", got, want)
	}
}

func TestSumsFile(t *testing.T) {
	got := string(sumsFile(map[string][]byte{"b.zip": {0xab}, "a.tar.gz": {0x01, 0x02}}))
	if want := "0102  a.tar.gz\nab  b.zip\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The test binary carries no module version, so any tag is a mismatch.
func TestVersionMismatch(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkVersion(exe, "v1.0.0"); err == nil {
		t.Error("want error for a binary without the tag version")
	}
}

func TestOutdirMustNotExist(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Chdir(filepath.Join(wd, "..", ".."))
	if err := release("v1.0.0", dir); err == nil {
		t.Error("want error for an existing output directory")
	}
}
