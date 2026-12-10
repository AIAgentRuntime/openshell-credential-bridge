package tenants

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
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

func testManager(t *testing.T, fr *fakeReader) *Manager {
	t.Helper()
	return New(memStore(t), func(Tenant) (backend.Reader, error) { return fr, nil })
}

func TestAPIUpsertRedactValuesAndRotate(t *testing.T) {
	fr := &fakeReader{vals: map[string]any{
		"global/kv/t-50933-rt-1/secret/svc.admin.x": map[string]any{"username": "v1"},
	}}
	m := testManager(t, fr)
	h := m.Handler()
	body, _ := json.Marshal(sample())

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/tenants", bytes.NewReader(body)))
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
	m1 := New(store, func(Tenant) (backend.Reader, error) { return fr, nil })
	if err := m1.Replace(t.Context(), sample()); err != nil {
		t.Fatal(err)
	}

	m2 := New(store, func(Tenant) (backend.Reader, error) { return fr, nil })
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
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/tenants", bytes.NewReader([]byte(c))))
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
