package tenants

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
)

type roleIdentity struct {
	started, release chan struct{}
	data             map[string]any
}

func (*roleIdentity) ID() string { return "workspace:team-a" }
func (i *roleIdentity) Read(_ context.Context, _, path string) (map[string]any, error) {
	if i.started != nil {
		close(i.started)
		<-i.release
	}
	if path != "granted" {
		return nil, backend.ErrForbidden
	}
	if i.data != nil {
		return i.data, nil
	}
	return map[string]any{"first": "A", "sibling": "B"}, nil
}

type fakeEnsurer struct {
	spec    identity.Spec
	id      *roleIdentity
	revoked int
	fail    bool
}

func (e *fakeEnsurer) Ensure(_ context.Context, s identity.Spec) (Identity, error) {
	e.spec = s
	if e.fail {
		return nil, errors.New("fixture denied")
	}
	return e.id, nil
}
func (e *fakeEnsurer) Revoke(string) error { e.revoked++; return nil }
func TestConfiguredBrokerDocumentAuthorityAndNoFallback(t *testing.T) {
	cfg := config.Broker{Enabled: true, Audience: "vault", Bindings: map[string]config.Binding{"team-a": {SA: "workspace-vault", Role: "role-a"}}}
	ids := &fakeEnsurer{id: &roleIdentity{}}
	m := New(ids, identity.Spec{JWT: "ambient-must-not-survive"}, cfg)
	cfg.Bindings["team-a"] = config.Binding{SA: "other", Role: "other"}
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer m.CloseBroker()
	if ids.spec.TokenNamespace != "team-a" || ids.spec.ServiceAccount != "workspace-vault" || ids.spec.Role != "role-a" || ids.spec.JWT != "" {
		t.Fatal("identity not pinned to explicit workspace binding")
	}
	for _, ws := range []string{"", "missing", "team-b"} {
		if m.Resolver(ws) != nil {
			t.Fatal("unconfigured workspace acquired identity")
		}
	}
	r := m.Resolver("team-a")
	refs := []backend.Reference{{Mount: "secret", Path: "granted", Key: "first"}, {Mount: "secret", Path: "granted", Key: "sibling"}}
	values, err := r.Resolve(t.Context(), refs)
	if err != nil || len(values) != 2 || values[0] != "A" || values[1] != "B" {
		t.Fatal("role-granted sibling fields rejected", err)
	}
	if stats := m.Stats(); stats.Miss == 0 {
		t.Fatalf("request cache was not counted: %+v", stats)
	}
	refs[0].Path = "seeded-denied"
	if _, err := r.Resolve(t.Context(), refs[:1]); !errors.Is(err, backend.ErrForbidden) {
		t.Fatal("role-denied path allowed")
	}
	m.CloseBroker()
	if _, err := r.Resolve(t.Context(), refs); !errors.Is(err, backend.ErrForbidden) {
		t.Fatal("closed identity fell back")
	}
}
func TestBrokerCloseDiscardsInFlightRead(t *testing.T) {
	id := &roleIdentity{started: make(chan struct{}), release: make(chan struct{})}
	m := New(&fakeEnsurer{id: id}, identity.Spec{}, config.Broker{Enabled: true, Audience: "vault", Bindings: map[string]config.Binding{"team-a": {SA: "sa", Role: "r"}}})
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	r := m.Resolver("team-a")
	done := make(chan error, 1)
	go func() {
		_, err := r.Resolve(t.Context(), []backend.Reference{{Mount: "secret", Path: "granted", Key: "first"}})
		done <- err
	}()
	<-id.started
	m.CloseBroker()
	close(id.release)
	if !errors.Is(<-done, backend.ErrForbidden) {
		t.Fatal("closed binding returned in-flight value")
	}
}
func TestBrokerInitializationFailsClosed(t *testing.T) {
	const secret = "ambient-jwt-must-not-leak"
	for _, enabled := range []bool{false, true} {
		ids := &fakeEnsurer{id: &roleIdentity{}, fail: true}
		m := New(ids, identity.Spec{JWT: secret}, config.Broker{Enabled: enabled, Audience: "vault", Bindings: map[string]config.Binding{"team-a": {SA: "sa", Role: "r"}}})
		err := m.Start(t.Context())
		if err == nil || m.Resolver("team-a") != nil {
			t.Fatal("failed identity initialized fallback")
		}
		if enabled && (!strings.Contains(err.Error(), "team-a") || !strings.Contains(err.Error(), "fixture denied") || strings.Contains(err.Error(), secret)) {
			t.Fatal(err)
		}
	}
}

func TestBrokerRequestCacheHasNoDefaultEntryLimit(t *testing.T) {
	data := make(map[string]any)
	refs := make([]backend.Reference, 600)
	for i := range refs {
		key := fmt.Sprintf("key-%d", i)
		data[key] = "fixture"
		refs[i] = backend.Reference{Mount: "secret", Path: "granted", Key: key}
	}
	m := New(&fakeEnsurer{id: &roleIdentity{data: data}}, identity.Spec{}, config.Broker{
		Enabled: true, Audience: "vault", RequestTTL: time.Minute,
		Bindings: map[string]config.Binding{"team-a": {SA: "sa", Role: "role"}},
	})
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.CloseBroker)
	for range 2 {
		values, err := m.Resolver("team-a").Resolve(t.Context(), refs)
		if err != nil || len(values) != len(refs) {
			t.Fatalf("Resolve = %d values, %v", len(values), err)
		}
	}
	if stats := m.Stats(); stats.Miss != 600 || stats.Hit != 600 {
		t.Fatalf("more than 256 fields did not remain cached: %+v", stats)
	}
}
