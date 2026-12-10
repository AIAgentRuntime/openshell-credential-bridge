package mountedfile_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/mountedfile"
)

func TestReaderReadsExactMappingAndRotation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	versions := filepath.Join(root, "versions")
	if err := os.Mkdir(versions, 0o700); err != nil {
		t.Fatal(err)
	}
	writeVersion := func(name, value string) string {
		t.Helper()
		dir := filepath.Join(versions, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "token"), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	v1 := writeVersion("v1", "first\n")
	v2 := writeVersion("v2", "second\n")
	dataLink := filepath.Join(root, "..data")
	if err := os.Symlink(v1, dataLink); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "token")
	if err := os.Symlink(filepath.Join("..data", "token"), file); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, file)
	ref := backend.Reference{Mount: "secret", Path: "team/service", Key: "token"}
	value, err := reader.ReadField(t.Context(), ref)
	if err != nil || value != "first\n" {
		t.Fatalf("first read = %q, %v", value, err)
	}
	if err := os.Remove(dataLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(v2, dataLink); err != nil {
		t.Fatal(err)
	}
	value, err = reader.ReadField(t.Context(), ref)
	if err != nil || value != "second\n" {
		t.Fatalf("rotated read = %q, %v", value, err)
	}
	_, err = reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "other"})
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("unmapped field = %v, want not found", err)
	}
}

func TestReaderRejectsMissingInvalidAndEscapingFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("do-not-read"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		set  func(string) string
		want error
	}{
		{name: "missing", set: func(root string) string { return filepath.Join(root, "missing") }, want: backend.ErrNotFound},
		{name: "empty", set: func(root string) string {
			path := filepath.Join(root, "empty")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}, want: backend.ErrInvalidData},
		{name: "directory", set: func(root string) string {
			path := filepath.Join(root, "directory")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		}, want: backend.ErrInvalidData},
		{name: "invalid utf8", set: func(root string) string {
			path := filepath.Join(root, "invalid-utf8")
			if err := os.WriteFile(path, []byte{0xff}, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}, want: backend.ErrInvalidData},
		{name: "symlink escape", set: func(root string) string {
			path := filepath.Join(root, "escape")
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
			return path
		}, want: backend.ErrForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := tc.set(root)
			reader := newReader(t, root, file)
			_, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("read = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReaderCloseIsIdempotent(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	file := filepath.Join(root, "token")
	if err := os.WriteFile(file, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, file)
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
	if !errors.Is(err, backend.ErrUnavailable) {
		t.Fatalf("read after close = %v, want unavailable", err)
	}
}

func TestReaderReadAndCloseAreSynchronized(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	file := filepath.Join(root, "token")
	if err := os.WriteFile(file, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, file)
	ref := backend.Reference{Mount: "secret", Path: "team/service", Key: "token"}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	closeResult := make(chan error, 1)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range 100 {
				_, err := reader.ReadField(t.Context(), ref)
				if err != nil && !errors.Is(err, backend.ErrUnavailable) {
					errs <- err
					return
				}
			}
		}()
	}
	close(start)
	go func() { closeResult <- reader.Close() }()
	wg.Wait()
	if err := <-closeResult; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errs:
		t.Fatalf("unexpected read error: %v", err)
	default:
	}
}

func TestReaderSupportsAliasedRootsAndMappingOrder(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(alias, "token")
	if err := os.WriteFile(file, []byte("aliased"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := mountedfile.New(config.FilesReader{
		MountRoots: []string{root, alias},
		Mappings:   []config.FileMapping{{Mount: "secret", Path: "team/service", Key: "token", File: file}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	value, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
	if err != nil || value != "aliased" {
		t.Fatalf("aliased root read = %q, %v; want aliased", value, err)
	}
}

func TestReaderRejectsReplacedRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := t.TempDir()
	file := filepath.Join(root, "token")
	if err := os.WriteFile(file, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, file)
	moved := root + "-moved"
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, root); err != nil {
		t.Fatal(err)
	}
	_, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
	if !errors.Is(err, backend.ErrForbidden) {
		t.Fatalf("replaced root read = %v, want forbidden", err)
	}
}

func TestReaderRejectsReplacedRootWithDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	file := filepath.Join(root, "token")
	if err := os.WriteFile(file, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, file)
	moved := root + "-moved"
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "token"), []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
	if !errors.Is(err, backend.ErrForbidden) {
		t.Fatalf("ordinary replaced root read = %v, want forbidden", err)
	}
}

func TestReaderRejectsOversizedFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	file := filepath.Join(root, "oversized")
	const maxFileBytes = 1 << 20
	if err := os.WriteFile(file, bytes.Repeat([]byte{'a'}, maxFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, file)
	_, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
	if !errors.Is(err, backend.ErrInvalidData) {
		t.Fatalf("oversized read = %v, want invalid data", err)
	}
}

func TestReaderRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	fifo := filepath.Join(root, "credential")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	reader := newReader(t, root, fifo)
	result := make(chan error, 1)
	go func() {
		_, err := reader.ReadField(t.Context(), backend.Reference{Mount: "secret", Path: "team/service", Key: "token"})
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, backend.ErrInvalidData) {
			t.Fatalf("FIFO read = %v, want invalid data", err)
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO read blocked")
	}
}

func newReader(t *testing.T, root, file string) *mountedfile.Reader {
	t.Helper()
	reader, err := mountedfile.New(config.FilesReader{
		MountRoots: []string{root},
		Mappings:   []config.FileMapping{{Mount: "secret", Path: "team/service", Key: "token", File: file}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	})
	return reader
}
