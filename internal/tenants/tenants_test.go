package tenants

import (
	"bytes"
	"io"
	"errors"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
)

type fakeReader struct {
	mu   sync.Mutex
	vals map[string]any // mount/logical -> data
	reads int
}

func (f *fakeReader) Read(_ context.Context, mount, path string) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	v, _ := f.vals[mount+"/"+path].(map[string]any)
	return v, nil
}

func memStore(t *testing.T) *gormstore.Store {
	t.Helper()
	s, err := gormstore.OpenMemory(t.Context(), []byte("v"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func sample() []Tenant {
	return []Tenant{{
		Namespace: "t-50933-rt-1", SA: "vault-sa", Token: "jwt-1", Role: "t-50933-rt-1",
		Mapping: []Entry{
			{Key: "username", Path: "/v1/global/kv/data/t-50933-rt-1/secret/svc.admin.x", Rotation: "1s"},
		},
	}}
}

type fakeEnsurer struct {
	mu    sync.Mutex
	fr    *fakeReader
	live  map[string]*fakeIdentity
	specs []identity.Spec
}

type fakeIdentity struct {
	id  string
	fr  *fakeReader
}

func (f *fakeIdentity) ID() string { return f.id }
func (f *fakeIdentity) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	return f.fr.Read(ctx, mount, path)
}

func (e *fakeEnsurer) Ensure(_ context.Context, spec identity.Spec) (Identity, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.live == nil {
		e.live = map[string]*fakeIdentity{}
	}
	e.specs = append(e.specs, spec)
	if e.live[spec.ID] == nil {
		e.live[spec.ID] = &fakeIdentity{id: spec.ID, fr: e.fr}
	}
	return e.live[spec.ID], nil
}

func (e *fakeEnsurer) Revoke(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.live, id)
	return nil
}

func testManager(t *testing.T, fr *fakeReader) *Manager {
	t.Helper()
	m := New(memStore(t), &fakeEnsurer{fr: fr}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	m.SetAuthToken("test-token")
	return m
}

func TestAPIUpsertRedactValuesAndRotate(t *testing.T) {
	fr := &fakeReader{vals: map[string]any{
		"global/kv/t-50933-rt-1/secret/svc.admin.x": map[string]any{"username": "v1"},
	}}
	m := testManager(t, fr)
	h := m.Handler()
	body, _ := json.Marshal(sample())

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authedRequest(http.MethodPut, "/api/v1/tenants", bytes.NewReader(body)))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}

	// Values land in memory without polling.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v := m.Values()["t-50933-rt-1"]["username"]; v == "v1" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := m.Values()["t-50933-rt-1"]["username"]; got != "v1" {
		t.Fatalf("value = %v", got)
	}

	// Rotation: change the source, in-memory value follows.
	fr.mu.Lock()
	fr.vals["global/kv/t-50933-rt-1/secret/svc.admin.x"] = map[string]any{"username": "v2"}
	fr.mu.Unlock()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if m.Values()["t-50933-rt-1"]["username"] == "v2" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("rotation did not refresh in-memory value")
}

func TestConfigSurvivesRestart(t *testing.T) {
	store := memStore(t)
	fr := &fakeReader{vals: map[string]any{
		"global/kv/t-50933-rt-1/secret/svc.admin.x": map[string]any{"username": "v1"},
	}}
	m1 := New(store, &fakeEnsurer{fr: fr}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	if err := m1.Replace(t.Context(), sample()); err != nil {
		t.Fatal(err)
	}

	m2 := New(store, &fakeEnsurer{fr: fr}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	if err := m2.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(m2.Redacted()) == 1 && m2.Values()["t-50933-rt-1"]["username"] == "v1" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("restart lost config: %+v", m2.Redacted())
}

func TestRejectsBadInput(t *testing.T) {
	m := testManager(t, &fakeReader{vals: map[string]any{}})
	h := m.Handler()
	cases := []string{
		`[{"namespace":"x","sa":"s","mapping":[{"key":"k","path":"/etc/passwd","rotation":"1s"}]}]`,
		`[{"namespace":"x","sa":"s","mapping":[{"key":"k","path":"/v1/m/data/p","rotation":"nope"}]}]`,
		`[{"namespace":"","sa":"s","mapping":[{"key":"k","path":"/v1/m/data/p","rotation":"1s"}]}]`,
		`[{"namespace":"x","sa":"s","mapping":[]}]`,
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, authedRequest(http.MethodPut, "/api/v1/tenants", bytes.NewReader([]byte(c))))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: code %d", c, rec.Code)
		}
	}
}
func TestWorkspacePrefixesDerivedFromMappings(t *testing.T) {
	m := testManager(t, &fakeReader{vals: map[string]any{}})
	if err := m.Replace(t.Context(), []Tenant{{
		Namespace: "t-itamid-os-1-rt1", SA: "vault-sa",
		Mapping: []Entry{
			{Key: "username", Path: "/v1/secret/data/t-itamid-os-1/svc.admin.x", Rotation: "60s"},
			{Key: "mylxx", Path: "/v1/secret/data/t-itamid-os-1/abc123", Rotation: "60s"},
			{Key: "solo", Path: "/v1/other/data/standalone-file", Rotation: "60s"},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	got, constrained := m.WorkspacePrefixes("t-itamid-os-1-rt1")
	if !constrained {
		t.Fatal("onboarded workspace must be constrained")
	}
	want := map[string]bool{"secret t-itamid-os-1/": false, "other standalone-file": false}
	for _, p := range got {
		if _, ok := want[p.Mount+" "+p.Prefix]; ok {
			want[p.Mount+" "+p.Prefix] = true
		}
	}
	if len(got) != 2 || !want["secret t-itamid-os-1/"] || !want["other standalone-file"] {
		t.Fatalf("derived prefixes = %+v", got)
	}
	if _, constrained := m.WorkspacePrefixes("t-itamid-os-1-rt2"); constrained {
		t.Fatal("non-onboarded workspace must not be constrained")
	}
}

func TestRemoveDropsConfigAndRevokesIdentity(t *testing.T) {
	fr := &fakeReader{vals: map[string]any{
		"global/kv/t-50933-rt-1/secret/svc.admin.x": map[string]any{"username": "v1"},
	}}
	ens := &fakeEnsurer{fr: fr}
	m := New(memStore(t), ens, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	if err := m.Replace(t.Context(), sample()); err != nil {
		t.Fatal(err)
	}
	if _, ok := ens.live["ns:t-50933-rt-1"]; !ok {
		t.Fatal("onboarding did not Ensure the tenant identity")
	}
	if err := m.Remove(t.Context(), "t-50933-rt-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := ens.live["ns:t-50933-rt-1"]; ok {
		t.Fatal("removal did not revoke the tenant identity")
	}
	if len(m.Redacted()) != 0 {
		t.Fatal("config still lists the removed tenant")
	}
	if _, ok := m.Values()["t-50933-rt-1"]; ok {
		t.Fatal("values of removed tenant linger")
	}
	if err := m.Remove(t.Context(), "t-50933-rt-1"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("second remove: want ErrNotFound, got %v", err)
	}
}

func TestPersistedConfigIsSealedWithKEK(t *testing.T) {
	fr := &fakeReader{vals: map[string]any{
		"global/kv/t-50933-rt-1/secret/svc.admin.x": map[string]any{"username": "v1"},
	}}
	store := memStore(t)
	codec, err := crypto.New(make([]byte, 32), "tenants-test")
	if err != nil {
		t.Fatal(err)
	}
	m := New(store, &fakeEnsurer{fr: fr}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	m.SetSealer(codec)
	if err := m.Replace(t.Context(), sample()); err != nil {
		t.Fatal(err)
	}
	obj, err := store.Get(t.Context(), storage.Key{ObjectType: Type, ID: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(obj.Payload, []byte("t-50933-rt-1")) || bytes.Contains(obj.Payload, []byte("jwt-1")) {
		t.Fatal("tenant config stored in plaintext despite sealer")
	}
	// A manager with the same KEK reads it back.
	m2 := New(store, &fakeEnsurer{fr: fr}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	m2.SetSealer(codec)
	if err := m2.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(m2.Redacted()) != 1 {
		t.Fatal("sealed config did not reload")
	}
	// A wrong KEK fails closed.
	bad, _ := crypto.New(make([]byte, 32), "other")
	m3 := New(store, &fakeEnsurer{fr: fr}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	m3.SetSealer(bad)
	if err := m3.Start(t.Context()); err == nil {
		t.Fatal("wrong KEK must not read the config")
	}
}

func authedRequest(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("Authorization", "Bearer test-token")
	return r
}

func TestAdminAPIRequiresBearerToken(t *testing.T) {
	m := testManager(t, &fakeReader{vals: map[string]any{}})
	h := m.Handler()
	body, _ := json.Marshal(sample())
	for _, tc := range []struct{ name, auth string }{
		{"no header", ""},
		{"wrong scheme", "Basic dGVzdA=="},
		{"wrong token", "Bearer nope"},
	} {
		var r *http.Request
		if tc.auth == "" {
			r = httptest.NewRequest(http.MethodPut, "/api/v1/tenants", bytes.NewReader(body))
		} else {
			r = httptest.NewRequest(http.MethodPut, "/api/v1/tenants", bytes.NewReader(body))
			r.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: want 401, got %d", tc.name, rec.Code)
		}
	}
	// GET /values also requires auth (it exposes secrets).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/values", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("values without auth: want 401, got %d", rec.Code)
	}
	// Unset token rejects everything, even with a header.
	m2 := New(memStore(t), &fakeEnsurer{}, identity.Spec{})
	rec = httptest.NewRecorder()
	h2 := m2.Handler()
	h2.ServeHTTP(rec, authedRequest(http.MethodGet, "/api/v1/tenants", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unset token: want 401, got %d", rec.Code)
	}
}
