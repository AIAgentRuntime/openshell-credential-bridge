package tenants

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
)

// gateKey marks the Resolve-under-test context so only that read blocks;
// background refreshers keep using the unmarked registration context.
type gateKey struct{}

// gateReader blocks exactly one marked read after arm() until its release
// channel closes; unmarked reads (background refreshers) never block.
type gateReader struct {
	mu      sync.Mutex
	started chan struct{}
	gate    chan struct{}
}

func (g *gateReader) arm() (started, release chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.started, g.gate = make(chan struct{}), make(chan struct{})
	return g.started, g.gate
}

func (g *gateReader) Read(ctx context.Context, _, _ string) (map[string]any, error) {
	if ctx.Value(gateKey{}) != nil {
		g.mu.Lock()
		gate, started := g.gate, g.started
		g.gate = nil // one-shot: only the first marked read blocks
		g.mu.Unlock()
		if gate != nil {
			close(started)
			<-gate
		}
	}
	return map[string]any{"password": "stale-value", "other": "stale-value"}, nil
}

type gateEnsurer struct{ g *gateReader }

// The ID only feeds Revoke bookkeeping, which gateEnsurer ignores.
func (g *gateReader) ID() string { return "gate" }

func (e gateEnsurer) Ensure(_ context.Context, _ identity.Spec) (Identity, error) { return e.g, nil }
func (gateEnsurer) Revoke(string) error                                           { return nil }

// gateManager mirrors brokerFixture with a controllable reader so a real
// WorkspaceResolver.Resolve can be parked inside its Vault read.
func gateManager(t *testing.T) (*Manager, *gateReader) {
	t.Helper()
	g := &gateReader{}
	m := New(memStore(t), gateEnsurer{g}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	m.EnableBroker(config.Broker{Enabled: true, Audience: "vault", Bindings: map[string]config.Binding{
		"a": {SA: "vault-sa", Role: "reader-a"}, "b": {SA: "vault-sa", Role: "reader-b"},
	}})
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.CloseBroker)
	return m, g
}

func upsertA(t *testing.T, m *Manager, key string) {
	t.Helper()
	tenant := Tenant{Namespace: "a", Mapping: []Entry{{Path: "/v1/secret/data/a/db", Key: key, Rotation: "1h"}}}
	if err := m.Upsert(t.Context(), tenant); err != nil {
		t.Fatal(err)
	}
}

type resolveResult struct {
	vals []string
	err  error
}

// parkResolve starts a workspace-"a" Resolve whose Vault read blocks until
// release closes, after the read is verifiably in flight.
func parkResolve(t *testing.T, m *Manager, g *gateReader, ref backend.Reference) (<-chan resolveResult, chan struct{}) {
	t.Helper()
	r := WorkspaceResolver{Manager: m, Workspace: "a"}
	started, release := g.arm()
	done := make(chan resolveResult, 1)
	go func() {
		vals, err := r.Resolve(context.WithValue(t.Context(), gateKey{}, true), []backend.Reference{ref})
		done <- resolveResult{vals, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve never reached the reader")
	}
	return done, release
}

func awaitForbidden(t *testing.T, done <-chan resolveResult, what string) {
	t.Helper()
	select {
	case res := <-done:
		if !errors.Is(res.err, backend.ErrForbidden) || len(res.vals) != 0 {
			t.Fatalf("late value returned after %s: count=%d err=%v", what, len(res.vals), res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve did not finish after release")
	}
}

// A Resolve parked in its Vault read must yield ErrForbidden when the
// workspace is deleted mid-flight, even though the read itself succeeds.
func TestBrokerResolveInFlightDelete(t *testing.T) {
	m, g := gateManager(t)
	upsertA(t, m, "password")
	ref := backend.Reference{Mount: "secret", Path: "a/db", Key: "password"}
	done, release := parkResolve(t, m, g, ref)
	if err := m.Remove(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	close(release)
	awaitForbidden(t, done, "delete")
	if _, ok := m.Values()["a"]; ok {
		t.Fatal("deleted workspace value resurrected")
	}
}

// The same parked Resolve must fail when the mapping is replaced mid-flight.
func TestBrokerResolveInFlightUpdate(t *testing.T) {
	m, g := gateManager(t)
	upsertA(t, m, "password")
	oldRef := backend.Reference{Mount: "secret", Path: "a/db", Key: "password"}
	done, release := parkResolve(t, m, g, oldRef)
	updated := Tenant{Namespace: "a", Mapping: []Entry{{Path: "/v1/secret/data/a/db", Key: "other", Rotation: "1h"}}}
	if err := m.Upsert(t.Context(), updated); err != nil {
		t.Fatal(err)
	}
	close(release)
	awaitForbidden(t, done, "update")
	if m.Allows("a", oldRef) {
		t.Fatal("stale field allowed after update")
	}
}

// Concurrent upserts on both workspaces must keep only each workspace's last
// field set, with no lost or cross-workspace authorization.
func TestBrokerConcurrentUpsertFieldIsolation(t *testing.T) {
	m := brokerFixture(t)
	// The fixture only seeds secret/a/db; give workspace b its own source.
	fr := m.ids.(*fakeEnsurer).fr
	fr.mu.Lock()
	fr.vals["secret/b/db"] = map[string]any{"password": "fixture-b"}
	fr.mu.Unlock()
	keys := []string{"x1", "x2", "x3", "x4", "x5", "password"}
	var wg sync.WaitGroup
	for _, ns := range []string{"a", "b"} {
		wg.Go(func() {
			for _, key := range keys {
				tenant := Tenant{Namespace: ns, Mapping: []Entry{{
					Path: "/v1/secret/data/" + ns + "/db", Key: key, Rotation: "60s"}}}
				if err := m.Upsert(t.Context(), tenant); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	for ns, other := range map[string]string{"a": "b", "b": "a"} {
		ref := backend.Reference{Mount: "secret", Path: ns + "/db", Key: "password"}
		stale := backend.Reference{Mount: "secret", Path: ns + "/db", Key: "x5"}
		cross := backend.Reference{Mount: "secret", Path: other + "/db", Key: "password"}
		if !m.Allows(ns, ref) || m.Allows(ns, stale) || m.Allows(ns, cross) {
			t.Fatalf("%s: field set wrong after concurrent upserts", ns)
		}
		vals, err := WorkspaceResolver{Manager: m, Workspace: ns}.Resolve(t.Context(), []backend.Reference{ref})
		want := map[string]string{"a": "fixture", "b": "fixture-b"}[ns]
		if err != nil || len(vals) != 1 || vals[0] != want {
			t.Fatalf("%s: resolve after concurrent upserts: count=%d err=%v", ns, len(vals), err)
		}
	}
}

// Rotating the token file invalidates the old bearer; the new one works.
func TestBrokerTokenFileRotationRevokesOldBearer(t *testing.T) {
	m := brokerFixture(t)
	h := m.Handler()
	const body = `{"mapping":[{"path":"/v1/secret/data/a/db","key":"password","rotation":"60s"}]}`
	put := func(token string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/api/v1/tenants/a", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("PUT got %d want %d", w.Code, want)
		}
	}
	put("a-bearer", http.StatusNoContent) // fixture token file
	if err := os.WriteFile(filepath.Join(m.broker.TokenDirectory, "a"), []byte("rotated-bearer\n"), 0600); err != nil {
		t.Fatal(err)
	}
	put("a-bearer", http.StatusUnauthorized)    // old token dead
	put("rotated-bearer", http.StatusNoContent) // new token live
	if !m.Allows("a", backend.Reference{Mount: "secret", Path: "a/db", Key: "password"}) {
		t.Fatal("rotation broke the live registration")
	}
}
