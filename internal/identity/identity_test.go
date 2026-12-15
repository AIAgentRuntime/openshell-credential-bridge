package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
)

func cacheOptsZero() cache.Options { return cache.Options{} }

// fakeFactory builds real (never-contacted) Vault clients; Manager only
// constructs and tracks them in these tests.
func fakeFactory(err error) Factory {
	return func(spec Spec) (*vault.Client, error) {
		if err != nil {
			return nil, err
		}
		jwt := filepath.Join(os.TempDir(), "identity-test-jwt")
		_ = os.WriteFile(jwt, []byte("stub-jwt"), 0600)
		return vault.New(config.Vault{
			Address: spec.Address, Namespace: spec.Namespace, Timeout: time.Second,
			Auth: config.Auth{Method: "kubernetes", Mount: spec.Mount, Role: spec.Role, JWTPath: jwt},
		})
	}
}

func TestEnsureDeduplicatesIdenticalSpecs(t *testing.T) {
	m := NewManager(fakeFactory(nil), cacheOptsZero())
	spec := Spec{ID: "a", Address: "https://vault.example", Mount: "kubernetes", Role: "r"}
	first, err := m.Ensure(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Ensure(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("identical specs must share one session")
	}
	if len(m.List()) != 1 {
		t.Fatalf("live = %d, want 1", len(m.List()))
	}
}

func TestEnsureRejectsIDReuseWithDifferentSpec(t *testing.T) {
	m := NewManager(fakeFactory(nil), cacheOptsZero())
	if _, err := m.Ensure(t.Context(), Spec{ID: "a", Address: "https://one", Mount: "k", Role: "r"}); err != nil {
		t.Fatal(err)
	}
	_, err := m.Ensure(t.Context(), Spec{ID: "a", Address: "https://two", Mount: "k", Role: "r"})
	if !errors.Is(err, ErrDifferent) {
		t.Fatalf("want ErrDifferent, got %v", err)
	}
}

func TestRevokeStopsSessionAndEvicts(t *testing.T) {
	m := NewManager(fakeFactory(nil), cacheOptsZero())
	spec := Spec{ID: "a", Address: "https://vault.example", Mount: "kubernetes", Role: "r"}
	id, err := m.Ensure(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	// A second reference keeps the session alive.
	if _, err := m.Ensure(t.Context(), spec); err != nil {
		t.Fatal(err)
	}
	if err := m.Revoke("a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get("a"); !ok {
		t.Fatal("session died with one reference remaining")
	}
	if _, err := id.Read(t.Context(), "secret", "x"); !errors.Is(err, ErrRevoked) {
		t.Logf("read after single revoke: %v (session still live, expected ok)", err)
	}
	if err := m.Revoke("a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get("a"); ok {
		t.Fatal("session survived final revoke")
	}
	if _, err := id.Read(t.Context(), "secret", "x"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("read after revoke: want ErrRevoked, got %v", err)
	}
	if err := m.Revoke("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestEnsureEnforcesLimitAndValidation(t *testing.T) {
	m := NewManager(fakeFactory(nil), cacheOptsZero())
	m.max = 2
	for i := 0; i < 2; i++ {
		if _, err := m.Ensure(t.Context(), Spec{ID: string(rune('a' + i)), Address: "https://v", Mount: "k", Role: "r"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Ensure(t.Context(), Spec{ID: "c", Address: "https://v", Mount: "k", Role: "r"}); !errors.Is(err, ErrLimit) {
		t.Fatalf("want ErrLimit, got %v", err)
	}
	if _, err := m.Ensure(t.Context(), Spec{ID: "", Address: "https://v", Mount: "k", Role: "r"}); !errors.Is(err, ErrSpec) {
		t.Fatalf("want ErrSpec, got %v", err)
	}
}

type countingReader struct {
	mu    sync.Mutex
	value string
	calls int
}

func (r *countingReader) Read(context.Context, string, string) (map[string]any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	return map[string]any{"k": r.value}, nil
}

func TestIdentityResolveForgetsCachedValue(t *testing.T) {
	reader := &countingReader{value: "v1"}
	resolver, err := cache.New(reader, "", cache.Options{TTL: time.Minute, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	id := &Identity{spec: Spec{ID: "ns:tenant-a"}, resolver: resolver}
	ref := backend.Reference{Mount: "secret", Path: "app/db", Key: "k"}
	resolve := func() string {
		t.Helper()
		values, err := id.Resolve(t.Context(), []backend.Reference{ref})
		if err != nil || len(values) != 1 {
			t.Fatalf("Resolve = %v, %v", values, err)
		}
		return values[0]
	}
	if got := resolve(); got != "v1" {
		t.Fatalf("first Resolve = %q, want v1", got)
	}
	reader.mu.Lock()
	reader.value = "v2"
	reader.mu.Unlock()
	if got := resolve(); got != "v1" {
		t.Fatalf("cached Resolve = %q, want v1 before Forget", got)
	}
	id.Forget(ref)
	if got := resolve(); got != "v2" {
		t.Fatalf("Resolve after Forget = %q, want v2", got)
	}
	reader.mu.Lock()
	calls := reader.calls
	reader.mu.Unlock()
	if calls != 2 {
		t.Fatalf("reader calls = %d, want 2", calls)
	}
}
