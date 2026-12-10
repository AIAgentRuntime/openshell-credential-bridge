//go:build linux

package mountedfile

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
)

func TestNewClosesRootsWhenLaterRootFails(t *testing.T) {
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	first := t.TempDir()
	missing := filepath.Join(t.TempDir(), "missing")
	_, err = New(configForRoots(first, missing))
	if err == nil {
		t.Fatal("New succeeded with a missing later root")
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) > len(before) {
		t.Fatalf("file descriptors grew after partial New failure: before=%d after=%d", len(before), len(after))
	}
}

func configForRoots(roots ...string) config.FilesReader {
	return config.FilesReader{
		MountRoots: roots,
		Mappings:   []config.FileMapping{{Mount: "secret", Path: "team/service", Key: "token", File: filepath.Join(roots[0], "token")}},
	}
}
