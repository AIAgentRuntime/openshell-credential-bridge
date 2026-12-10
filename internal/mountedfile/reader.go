// Package mountedfile reads explicitly mapped credential fields from read-only mounts.
package mountedfile

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unicode/utf8"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
)

type mappingKey struct {
	mount string
	path  string
	key   string
}

type root struct {
	configured string
	canonical  string
	info       os.FileInfo
	dir        *os.File
}

// Reader opens the mapped file for every field read. It retains paths, never contents.
type Reader struct {
	mu       sync.RWMutex
	closed   bool
	roots    []root
	mappings map[mappingKey]string
}

const maxCredentialFileBytes = 1 << 20

var (
	_ backend.Reader      = (*Reader)(nil)
	_ backend.FieldReader = (*Reader)(nil)
	_ backend.FieldSizer  = (*Reader)(nil)
)

func New(cfg config.FilesReader) (*Reader, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	roots := make([]root, 0, len(cfg.MountRoots))
	for _, configured := range cfg.MountRoots {
		canonical, err := filepath.EvalSymlinks(configured)
		if err != nil {
			for _, existing := range roots {
				_ = existing.dir.Close()
			}
			return nil, backend.ErrUnavailable
		}
		info, err := os.Stat(canonical)
		if err != nil || !info.IsDir() {
			for _, existing := range roots {
				_ = existing.dir.Close()
			}
			return nil, backend.ErrUnavailable
		}
		dir, err := openRoot(canonical)
		if err != nil {
			for _, existing := range roots {
				_ = existing.dir.Close()
			}
			return nil, backend.ErrUnavailable
		}
		dirInfo, err := dir.Stat()
		if err != nil {
			_ = dir.Close()
			for _, existing := range roots {
				_ = existing.dir.Close()
			}
			return nil, backend.ErrUnavailable
		}
		roots = append(roots, root{configured: configured, canonical: canonical, info: dirInfo, dir: dir})
	}
	mappings := make(map[mappingKey]string, len(cfg.Mappings))
	for _, mapping := range cfg.Mappings {
		mappings[mappingKey{mount: mapping.Mount, path: mapping.Path, key: mapping.Key}] = mapping.File
	}
	return &Reader{roots: roots, mappings: mappings}, nil
}

func (r *Reader) FieldSize(ctx context.Context, ref backend.Reference) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	configured, ok := r.mappings[mappingKey{mount: ref.Mount, path: ref.Path, key: ref.Key}]
	if !ok {
		return 0, backend.ErrNotFound
	}
	for attempt := 0; attempt < 2; attempt++ {
		size, err := r.fieldSize(ctx, configured)
		if !errors.Is(err, backend.ErrNotFound) || attempt == 1 {
			return size, err
		}
		runtime.Gosched()
	}
	panic("unreachable")
}

func (r *Reader) fieldSize(ctx context.Context, configured string) (int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return 0, backend.ErrUnavailable
	}
	configuredRoot, ok := r.configuredRoot(configured)
	if !ok {
		return 0, backend.ErrForbidden
	}
	currentRoot, err := filepath.EvalSymlinks(configuredRoot.configured)
	if err != nil || currentRoot != configuredRoot.canonical {
		return 0, backend.ErrForbidden
	}
	currentInfo, err := os.Stat(configuredRoot.configured)
	if err != nil || !os.SameFile(configuredRoot.info, currentInfo) {
		return 0, backend.ErrForbidden
	}
	canonical, err := filepath.EvalSymlinks(configured)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, backend.ErrNotFound
		}
		return 0, backend.ErrUnavailable
	}
	relative, err := filepath.Rel(configuredRoot.canonical, canonical)
	if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || hasParentPrefix(relative) {
		return 0, backend.ErrForbidden
	}
	file, err := openMappedFile(configuredRoot.dir, configuredRoot.canonical, canonical)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, backend.ErrNotFound
		}
		return 0, backend.ErrUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, backend.ErrUnavailable
	}
	if !info.Mode().IsRegular() {
		return 0, backend.ErrInvalidData
	}
	if info.Size() < 0 || info.Size() > maxCredentialFileBytes {
		return 0, backend.ErrInvalidData
	}
	return info.Size(), nil
}

func (r *Reader) ReadField(ctx context.Context, ref backend.Reference) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	configured, ok := r.mappings[mappingKey{mount: ref.Mount, path: ref.Path, key: ref.Key}]
	if !ok {
		return "", backend.ErrNotFound
	}
	return readWithNotFoundRetry(ctx, func() (string, error) {
		return r.readConfiguredField(ctx, configured)
	})
}

func readWithNotFoundRetry(ctx context.Context, read func() (string, error)) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		value, err := read()
		if !errors.Is(err, backend.ErrNotFound) || attempt == 1 {
			return value, err
		}
		runtime.Gosched()
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	panic("unreachable")
}

func (r *Reader) readConfiguredField(ctx context.Context, configured string) (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return "", backend.ErrUnavailable
	}
	configuredRoot, ok := r.configuredRoot(configured)
	if !ok {
		return "", backend.ErrForbidden
	}
	currentRoot, err := filepath.EvalSymlinks(configuredRoot.configured)
	if err != nil || currentRoot != configuredRoot.canonical {
		return "", backend.ErrForbidden
	}
	currentInfo, err := os.Stat(configuredRoot.configured)
	if err != nil || !os.SameFile(configuredRoot.info, currentInfo) {
		return "", backend.ErrForbidden
	}
	canonical, err := filepath.EvalSymlinks(configured)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", backend.ErrNotFound
		}
		return "", backend.ErrUnavailable
	}
	relative, err := filepath.Rel(configuredRoot.canonical, canonical)
	if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || hasParentPrefix(relative) {
		return "", backend.ErrForbidden
	}
	file, err := openMappedFile(configuredRoot.dir, configuredRoot.canonical, canonical)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", backend.ErrNotFound
		}
		return "", backend.ErrUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", backend.ErrUnavailable
	}
	if !info.Mode().IsRegular() {
		return "", backend.ErrInvalidData
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCredentialFileBytes+1))
	if err != nil {
		return "", backend.ErrUnavailable
	}
	if len(data) == 0 || len(data) > maxCredentialFileBytes || !utf8.Valid(data) {
		return "", backend.ErrInvalidData
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return string(data), nil
}

// Read satisfies the path-oriented Reader contract. Resolver prefers ReadField.
func (r *Reader) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	values := make(map[string]any)
	for key := range r.mappings {
		if key.mount != mount || key.path != path {
			continue
		}
		value, err := r.ReadField(ctx, backend.Reference{Mount: mount, Path: path, Key: key.key})
		if err != nil {
			return nil, err
		}
		values[key.key] = value
	}
	if len(values) == 0 {
		return nil, backend.ErrNotFound
	}
	return values, nil
}

func (r *Reader) configuredRoot(path string) (*root, bool) {
	for i := range r.roots {
		root := &r.roots[i]
		rel, err := filepath.Rel(root.configured, path)
		if err == nil && rel != "." && rel != ".." && !filepath.IsAbs(rel) &&
			!hasParentPrefix(rel) {
			return root, true
		}
	}
	return nil, false
}

// Close releases the fixed mount-root directory descriptors.
func (r *Reader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var first error
	for _, root := range r.roots {
		if err := root.dir.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func hasParentPrefix(path string) bool {
	return len(path) >= 3 && path[:3] == ".."+string(filepath.Separator)
}
