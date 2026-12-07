//go:build linux

package mountedfile

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenMappedFileFallsBackOnEPERM(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "credential")
	if err := os.WriteFile(path, []byte("fallback"), 0o600); err != nil {
		t.Fatal(err)
	}
	rootFile, err := openRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer rootFile.Close()
	original := openat2
	openat2 = func(int, string, *unix.OpenHow) (int, error) {
		return -1, unix.EPERM
	}
	defer func() { openat2 = original }()
	file, err := openMappedFile(rootFile, root, path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "fallback" {
		t.Fatalf("fallback contents = %q, want fallback", data)
	}
}
