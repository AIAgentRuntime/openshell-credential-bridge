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

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
)

func brokerFixture(t *testing.T) *Manager {
	t.Helper()
	m := testManager(t, &fakeReader{vals: map[string]any{"secret/a/db": map[string]any{"password": "fixture", "other": "hidden"}}})
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("a-bearer\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m.EnableBroker(config.Broker{Enabled: true, Audience: "vault", TokenDirectory: dir, Bindings: map[string]config.Binding{
		"a": {SA: "vault-sa", Role: "reader-a"}, "b": {SA: "vault-sa", Role: "reader-b"},
	}})
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.CloseBroker)
	return m
}

func TestBrokerWorkspaceAPI(t *testing.T) {
	m := brokerFixture(t)
	h := m.Handler()
	const url = "/api/v1/tenants/a"
	const body = `{"mapping":[{"path":"/v1/secret/data/a/db","key":"password","rotation":"60s"}]}`
	call := func(method, path, token, doc string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(doc))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d", method, path, w.Code, want)
		}
	}
	call("GET", "/api/v1/values", "a-bearer", "", 401)
	call("GET", "/api/v1/tenants", "a-bearer", "", 401)
	call("PUT", "/api/v1/tenants", "a-bearer", "[]", 401)
	call("DELETE", url, "a-bearer", "", 401)
	call("PUT", "/api/v1/tenants/b", "a-bearer", body, 401)
	for _, bad := range []string{`"namespace":"b"`, `"token":"user-jwt"`, `"role":"admin"`, `"sa":"other"`, `"unknown":true`} {
		call("PUT", url, "a-bearer", "{"+bad+","+body[1:], 400)
	}
	for _, path := range []string{"a/../db", "a/db#x", "a/%2e%2e/db"} {
		call("PUT", url, "a-bearer", strings.Replace(body, "a/db", path, 1), 400)
	}
	call("PUT", url, "a-bearer", strings.Replace(body, `,"rotation":"60s"`, "", 1), 204)
	call("PUT", url, "a-bearer", body, 204)
	ids := m.ids.(*fakeEnsurer)
	if len(ids.specs) != 1 {
		t.Fatal("duplicate registration retained a second identity")
	}
	s := ids.specs[0]
	if s.TokenNamespace != "a" || s.ServiceAccount != "vault-sa" || s.Role != "reader-a" || s.JWT != "" {
		t.Fatal("identity not pinned to platform binding")
	}
	ref := backend.Reference{Mount: "secret", Path: "a/db", Key: "password"}
	r := WorkspaceResolver{Manager: m, Workspace: "a"}
	if !m.Allows("a", ref) || m.Allows("b", ref) {
		t.Fatal("unexpected field authorization")
	}
	vals, err := r.Resolve(t.Context(), []backend.Reference{ref})
	if err != nil || len(vals) != 1 || vals[0] != "fixture" {
		t.Fatal("missing authorized field")
	}
	other := ref
	other.Key = "other"
	if _, err := r.Resolve(t.Context(), []backend.Reference{other}); !errors.Is(err, backend.ErrForbidden) {
		t.Fatal("sibling field allowed")
	}
	call("PUT", url, "a-bearer", strings.Replace(body, "password", "other", 1), 204)
	if m.Allows("a", ref) || !m.Allows("a", other) {
		t.Fatal("stale field after update")
	}
	call(http.MethodDelete, url, "test-token", "", 204)
	if _, err := r.Resolve(t.Context(), []backend.Reference{other}); !errors.Is(err, backend.ErrForbidden) {
		t.Fatal("read after delete")
	}
}

func TestBrokerConcurrentUpsertAndRestart(t *testing.T) {
	m := brokerFixture(t)
	var wg sync.WaitGroup
	for _, ns := range []string{"a", "b"} {
		wg.Go(func() {
			if err := m.Upsert(t.Context(), Tenant{Namespace: ns, Mapping: []Entry{{Path: "/v1/secret/data/" + ns + "/db", Key: "password", Rotation: "60s"}}}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(m.Redacted()) != 2 {
		t.Fatal("lost concurrent registration")
	}
	restarted := New(m.store, &fakeEnsurer{fr: &fakeReader{}}, identity.Spec{})
	restarted.EnableBroker(m.broker)
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer restarted.CloseBroker()
	if len(restarted.Redacted()) != 2 {
		t.Fatal("lost persisted mappings")
	}
	if err := m.Remove(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Remove(t.Context(), "a"); err == nil {
		t.Fatal("stale writer overwrote newer registration")
	}
	if len(restarted.Redacted()) != 2 {
		t.Fatal("failed write altered live state")
	}
}

type blockedReader struct{ started, release chan struct{} }

func (b blockedReader) ID() string { return "ns:a" }
func (b blockedReader) Read(context.Context, string, string) (map[string]any, error) {
	close(b.started)
	<-b.release
	return map[string]any{"password": "stale"}, nil
}
func TestBrokerLateRefreshAfterDelete(t *testing.T) {
	m := brokerFixture(t)
	tenant := Tenant{Namespace: "a", Mapping: []Entry{{Path: "/v1/secret/data/a/db", Key: "password", Rotation: "60s"}}}
	if err := m.Upsert(t.Context(), tenant); err != nil {
		t.Fatal(err)
	}
	b := blockedReader{make(chan struct{}), make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); m.refreshOnce(ctx, tenant, b, tenant.Mapping[0], map[Inject]string{}) }()
	<-b.started
	cancel()
	if err := m.Remove(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	close(b.release)
	<-done
	if _, ok := m.Values()["a"]; ok {
		t.Fatal("stale value returned after removal")
	}
}

func TestBrokerIdentityOnlyRegistration(t *testing.T) {
	m := brokerFixture(t)
	h := m.Handler()
	put := func(token, route, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/tenants"+route, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
	}
	const triple = `{"workspace":"a","sa":"vault-sa","role":"reader-a"}`
	put("a-bearer", "/a", triple, 400)
	put("test-token", "/b", triple, 400)
	put("test-token", "", `[{"workspace":"a","sa":"vault-sa","role":"reader-b"}]`, 400)
	put("test-token", "", "["+triple+"]", 204)
	ref := backend.Reference{Mount: "global/kv", Path: "finance/prod/mysql", Key: "password"}
	if !m.Allows("a", ref) || m.Allows("b", ref) || len(m.Values()) != 0 {
		t.Fatal("invalid policy-only registration")
	}
	put("test-token", "/a", `{"workspace":"a","sa":"vault-sa","role":"reader-a","mapping":[]}`, 400)
	put("a-bearer", "/a", `{"workspace":"a","mapping":[{"path":"/v1/global/kv/data/finance/prod/mysql","key":"password"}]}`, 204)
	if !m.Allows("a", ref) {
		t.Fatal("non-workspace document rejected")
	}
	ref.Key = "other"
	if m.Allows("a", ref) {
		t.Fatal("field restriction lost")
	}
	put("a-bearer", "/a", triple, 400)
	if m.Allows("a", ref) {
		t.Fatal("workspace token widened permissions")
	}
}

func TestBrokerDeploymentBindings(t *testing.T) {
	m := brokerFixture(t)
	if err := m.Upsert(t.Context(), Tenant{Namespace: "a", Mapping: []Entry{{Key: "password", Path: "/v1/secret/data/a/db"}}}); err != nil {
		t.Fatal(err)
	}
	b := m.broker
	b.PolicyOnly = true
	b.TokenDirectory = ""
	delete(b.Bindings, "a")
	ids := &fakeEnsurer{fr: &fakeReader{vals: map[string]any{"global/kv/finance/db": map[string]any{"password": "ok"}}}}
	next := New(m.store, ids, identity.Spec{})
	next.EnableBroker(b)
	if err := next.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer next.CloseBroker()
	if len(ids.specs) != 1 || ids.specs[0].TokenNamespace != "b" || ids.specs[0].Role != "reader-b" || ids.specs[0].ServiceAccount != "vault-sa" {
		t.Fatal("wrong identity")
	}
	if err := next.Replace(t.Context(), nil); err == nil {
		t.Fatal("deployment config overwritten")
	}
	ref := backend.Reference{Mount: "global/kv", Path: "finance/db", Key: "password"}
	vals, err := WorkspaceResolver{Manager: next, Workspace: "b"}.Resolve(t.Context(), []backend.Reference{ref})
	if err != nil || len(vals) != 1 || vals[0] != "ok" || next.Allows("a", ref) {
		t.Fatal("unexpected deployment routing")
	}
}
