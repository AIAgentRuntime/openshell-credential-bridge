package tenants

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
)

type fakeReader struct {
	mu    sync.Mutex
	vals  map[string]any // mount/logical -> data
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
	// override builds the identity Ensure returns, so a test can choose an
	// implementation with or without a cached read path.
	override func(identity.Spec) Identity
}

type fakeIdentity struct {
	id string
	fr *fakeReader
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
	if e.override != nil {
		return e.override(spec), nil
	}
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

// resolverIdentity is an Identity that also exposes a cached read path, the way
// *identity.Identity does. Only such an identity can serve driver reads.
type resolverIdentity struct {
	id string
	fr *fakeReader
	TenantResolver
}

func (r *resolverIdentity) ID() string { return r.id }
func (r *resolverIdentity) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	return r.fr.Read(ctx, mount, path)
}

// An onboarded tenant never resolves under another identity: with its own
// persona the tenant wins, without one nothing is chosen (the driver's default
// is the safe answer), and a workspace the API does not manage keeps its
// config-declared fallback.
func TestResolverForNeverFallsBackToAnotherIdentity(t *testing.T) {
	configRole := TenantResolver(&recordingResolver{})

	if got, managed := onboarded(t, true).ResolverFor("t-50933-rt-1", configRole); got == nil || !managed {
		t.Fatal("an onboarded tenant must resolve under its own persona")
	}
	if got, managed := onboarded(t, false).ResolverFor("t-50933-rt-1", configRole); got != nil || !managed {
		t.Fatal("a tenant with no identity must be reported onboarded with no resolver")
	}
	if got, managed := onboarded(t, true).ResolverFor("t-not-onboarded", configRole); got != configRole || managed {
		t.Fatal("a workspace the tenant API does not manage keeps its config role")
	}
}

// plainIdentity has no cached read path, so the driver must keep its default.
type plainIdentity struct {
	id string
	fr *fakeReader
}

func (p *plainIdentity) ID() string { return p.id }
func (p *plainIdentity) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	return p.fr.Read(ctx, mount, path)
}

// recordingResolver stands in for the tenant persona's cached read path.
type recordingResolver struct{}

func (r *recordingResolver) Resolve(context.Context, []backend.Reference) ([]string, error) {
	return nil, nil
}
func (r *recordingResolver) Forget(backend.Reference) {}

// onboarded builds a manager whose tenant is already onboarded. With a resolver
// the tenant's persona exposes a cached read path; without one it does not.
func onboarded(t *testing.T, withResolver bool) *Manager {
	t.Helper()
	fr := &fakeReader{vals: map[string]any{
		"global/kv/t-50933-rt-1/secret/svc.admin.x": map[string]any{"username": "v1"},
	}}
	ens := &fakeEnsurer{fr: fr}
	if withResolver {
		ens.override = func(spec identity.Spec) Identity {
			return &resolverIdentity{id: spec.ID, fr: fr, TenantResolver: &recordingResolver{}}
		}
	}
	m := New(memStore(t), ens, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	m.SetAuthToken("test-token")
	if err := m.Replace(t.Context(), sample()); err != nil {
		t.Fatal(err)
	}
	return m
}

// An onboarded tenant's own persona serves driver reads, so its Vault policy
// applies; a workspace that is not onboarded keeps the default identity.
func TestResolverExposesTheOnboardedTenantPersona(t *testing.T) {
	m := onboarded(t, true)
	if m.Resolver("t-50933-rt-1") == nil {
		t.Fatal("an onboarded tenant must expose its own resolver")
	}
	if m.Resolver("not-onboarded") != nil {
		t.Fatal("a workspace that is not onboarded must fall back to the default")
	}
}

// A tenant whose identity has no cached read path leaves the driver on its
// default resolver rather than failing the read.
func TestResolverStaysNilWithoutACachedReadPath(t *testing.T) {
	m := onboarded(t, false)
	if m.Resolver("t-50933-rt-1") != nil {
		t.Fatal("an identity without a cached read path must leave the driver on its default")
	}
}

func TestInjectPushesOnFirstValueChangeAndRetries(t *testing.T) {
	fr := &fakeReader{vals: map[string]any{
		"secret/app/db": map[string]any{"password": "v1"},
	}}
	m := testManager(t, fr)
	var mu sync.Mutex
	var calls []InjectRequest
	failFirst := true
	pushed := make(chan InjectRequest, 8)
	m.SetInjector(func(_ context.Context, req InjectRequest) error {
		mu.Lock()
		calls = append(calls, req)
		fail := failFirst
		failFirst = false
		mu.Unlock()
		pushed <- req
		if fail {
			return errors.New("gateway temporarily unavailable")
		}
		return nil
	})
	tenants := []Tenant{{
		Namespace: "tenant-a", SA: "vault-sa", Role: "tenant-a",
		Mapping: []Entry{{
			Key: "password", Path: "/v1/secret/data/app/db", Rotation: "50ms",
			Inject: []Inject{{Provider: "app-provider", Credential: "DB_PASSWORD"}},
		}},
	}}
	if err := m.Replace(t.Context(), tenants); err != nil {
		t.Fatal(err)
	}
	waitPush := func(label string) InjectRequest {
		t.Helper()
		select {
		case req := <-pushed:
			return req
		case <-time.After(2 * time.Second):
			t.Fatalf("no inject push for %s", label)
			return InjectRequest{}
		}
	}
	first := waitPush("first value")
	if first.Workspace != "tenant-a" || first.Provider != "app-provider" ||
		first.Credential != "DB_PASSWORD" || first.Reference != "hcv:secret/data/app/db#password" {
		t.Fatalf("first inject request = %+v", first)
	}
	// The first push failed, so the unchanged value is retried on the next tick.
	second := waitPush("retry")
	if second != first {
		t.Fatalf("retry = %+v, want %+v", second, first)
	}
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	before := len(calls)
	mu.Unlock()

	fr.mu.Lock()
	fr.vals["secret/app/db"] = map[string]any{"password": "v2"}
	fr.mu.Unlock()
	changed := waitPush("changed value")
	if changed != first {
		t.Fatalf("change push = %+v, want same reference %+v", changed, first)
	}
	time.Sleep(120 * time.Millisecond)
	mu.Lock()
	after := len(calls)
	mu.Unlock()
	if after != before+1 {
		t.Fatalf("pushes after change = %d, want exactly one more (%d)", after-before, after)
	}
}

func TestInjectTargetRejectedWithoutInjector(t *testing.T) {
	fr := &fakeReader{}
	m := testManager(t, fr)
	err := m.Replace(t.Context(), []Tenant{{
		Namespace: "tenant-a", SA: "vault-sa", Role: "tenant-a",
		Mapping: []Entry{{
			Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1s",
			Inject: []Inject{{Provider: "p", Credential: "K"}},
		}},
	}})
	if err == nil {
		t.Fatal("inject target without an injector must be rejected")
	}
}

func TestManagerResolverExposesTheRealIdentityPersona(t *testing.T) {
	jwt := filepath.Join(t.TempDir(), "jwt")
	if err := os.WriteFile(jwt, []byte("stub"), 0600); err != nil {
		t.Fatal(err)
	}
	idMgr := identity.NewManager(func(spec identity.Spec) (*vault.Client, error) {
		return vault.New(config.Vault{
			Address: spec.Address, Timeout: time.Second,
			Auth: config.Auth{Method: "kubernetes", Mount: spec.Mount, Role: spec.Role, JWTPath: jwt},
		})
	}, cache.Options{})
	real, err := idMgr.Ensure(t.Context(), identity.Spec{ID: "ns:tenant-a", Address: "https://vault.example", Mount: "kubernetes", Role: "tenant-a"})
	if err != nil {
		t.Fatal(err)
	}
	m := New(memStore(t), &fakeEnsurer{override: func(identity.Spec) Identity { return real }}, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	if err := m.Replace(t.Context(), []Tenant{{
		Namespace: "tenant-a", SA: "vault-sa", Role: "tenant-a",
		Mapping: []Entry{{Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1h"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if m.Resolver("tenant-a") == nil {
		t.Fatal("the Identity Manager persona must satisfy TenantResolver")
	}
}

func TestInjectValidationRejectsMalformedTargets(t *testing.T) {
	cases := []struct {
		name  string
		entry Entry
	}{
		{"missing provider", Entry{Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1s", Inject: []Inject{{Credential: "P"}}}},
		{"missing credential", Entry{Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1s", Inject: []Inject{{Provider: "p"}}}},
		{"duplicate target", Entry{Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1s", Inject: []Inject{{Provider: "p", Credential: "P"}, {Provider: "p", Credential: "P"}}}},
		{"non-hcv field name", Entry{Key: "bad key", Path: "/v1/secret/data/app/db", Rotation: "1s", Inject: []Inject{{Provider: "p", Credential: "P"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := testManager(t, &fakeReader{})
			m.SetInjector(func(context.Context, InjectRequest) error { return nil })
			err := m.Replace(t.Context(), []Tenant{{Namespace: "tenant-a", SA: "vault-sa", Mapping: []Entry{tc.entry}}})
			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

type strictEnsurer struct {
	mu      sync.Mutex
	fr      *fakeReader
	live    map[string]identity.Spec
	ensures []identity.Spec
	revokes []string
}

func (e *strictEnsurer) Ensure(_ context.Context, spec identity.Spec) (Identity, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.live == nil {
		e.live = map[string]identity.Spec{}
	}
	if old, ok := e.live[spec.ID]; ok {
		if old != spec {
			return nil, fmt.Errorf("%w: %s", identity.ErrDifferent, spec.ID)
		}
		return &fakeIdentity{id: spec.ID, fr: e.fr}, nil
	}
	e.live[spec.ID] = spec
	e.ensures = append(e.ensures, spec)
	return &fakeIdentity{id: spec.ID, fr: e.fr}, nil
}

func (e *strictEnsurer) Revoke(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.live, id)
	e.revokes = append(e.revokes, id)
	return nil
}

func TestReplaceAppliesChangedTenantRole(t *testing.T) {
	fr := &fakeReader{vals: map[string]any{
		"secret/app/db": map[string]any{"password": "v1"},
	}}
	ens := &strictEnsurer{fr: fr}
	m := New(memStore(t), ens, identity.Spec{Address: "https://vault.example", Mount: "kubernetes"})
	if err := m.Replace(t.Context(), []Tenant{{
		Namespace: "tenant-a", SA: "vault-sa", Role: "role-a",
		Mapping: []Entry{{Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1h"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Replace(t.Context(), []Tenant{{
		Namespace: "tenant-a", SA: "vault-sa", Role: "role-b",
		Mapping: []Entry{{Key: "password", Path: "/v1/secret/data/app/db", Rotation: "1h"}},
	}}); err != nil {
		t.Fatal(err)
	}
	ens.mu.Lock()
	defer ens.mu.Unlock()
	if len(ens.revokes) != 1 || ens.revokes[0] != "ns:tenant-a" {
		t.Fatalf("revokes = %v, want old tenant identity released", ens.revokes)
	}
	if got := ens.live["ns:tenant-a"].Role; got != "role-b" {
		t.Fatalf("live role = %q, want role-b", got)
	}
}
