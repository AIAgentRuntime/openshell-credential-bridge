package driver

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/mountedfile"
)

func TestReferenceWithDataInMountIsRejectedForFiles(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "token")
	if err := os.WriteFile(file, []byte("mounted-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	ambiguous := config.FilesReader{
		MountRoots: []string{root},
		Mappings: []config.FileMapping{{
			Mount: "platform/data/kv",
			Path:  "path",
			Key:   "token",
			File:  file,
		}},
	}
	if err := ambiguous.Validate(); err == nil || !strings.Contains(err.Error(), "first /data/") {
		t.Fatalf("ambiguous files mapping validation = %v, want actionable first-/data/ error", err)
	}

	files := config.FilesReader{
		MountRoots: []string{root},
		Mappings: []config.FileMapping{{
			Mount: "platform/kv",
			Path:  "path",
			Key:   "token",
			File:  file,
		}},
	}
	if err := files.Validate(); err != nil {
		t.Fatal(err)
	}
	reader, err := mountedfile.New(files)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	resolver, err := cache.New(reader, "", cache.Options{FileBudget: cache.NewFileResolveBudget()})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseReference("hcv:platform/kv/data/path#token")
	if err != nil {
		t.Fatal(err)
	}
	if parsed != (backend.Reference{Mount: "platform/kv", Path: "path", Key: "token"}) {
		t.Fatalf("parsed safe reference = %+v", parsed)
	}
	values, err := resolver.Resolve(t.Context(), []backend.Reference{parsed})
	if err != nil || len(values) != 1 || values[0] != "mounted-value" {
		t.Fatalf("safe files round-trip = %v, %v; want mounted value", values, err)
	}
	if _, err := resolver.Resolve(t.Context(), []backend.Reference{{Mount: "platform/data/kv", Path: "path", Key: "token"}}); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("unvalidated ambiguous reference resolve = %v, want not found", err)
	}
}
