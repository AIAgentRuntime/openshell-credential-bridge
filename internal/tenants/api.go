package tenants

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

// Handler exposes the management API:
//
//	PUT    /api/v1/tenants           body: []Tenant  (full replace, persists to store)
//	PUT    /api/v1/tenants/{ns}      broker only: replace one mapping set
//	DELETE /api/v1/tenants/{ns}      remove one tenant (identity revoked, values dropped)
//	GET    /api/v1/tenants           configured tenants (tokens redacted)
//	GET    /api/v1/values            current in-memory values
//
// Every route requires Authorization: Bearer <token> once a token is set
// (SetAuthToken); without one the handler answers 401 everywhere. The token
// comparison is constant-time.
func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /api/v1/tenants/{namespace}", func(w http.ResponseWriter, r *http.Request) {
		if err := m.Remove(r.Context(), r.PathValue("namespace")); err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, storage.ErrNotFound) {
				code = http.StatusNotFound
			}
			http.Error(w, err.Error(), code)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /api/v1/tenants", func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var list []Tenant
		dec := json.NewDecoder(r.Body)
		if m.broker.Enabled {
			dec.DisallowUnknownFields()
		}
		if err := dec.Decode(&list); err != nil || list == nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		if err := m.Replace(r.Context(), list); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/v1/tenants", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, m.Redacted())
	})
	mux.HandleFunc("GET /api/v1/values", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, m.Values())
	})
	admin := m.authorize(mux)
	if !m.broker.Enabled {
		return admin
	}
	routes := http.NewServeMux()
	routes.Handle("/", admin)
	routes.HandleFunc("PUT /api/v1/tenants/{namespace}", m.putWorkspace)
	return routes
}

// Workspace bearers only reach this method, never the admin list, delete,
// full-replacement or plaintext values routes.
func (m *Manager) putWorkspace(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("namespace")
	got, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	m.mu.RLock()
	admin := m.adminToken
	m.mu.RUnlock()
	_, bound := m.broker.Bindings[ns]
	isAdmin := admin != "" && hmac.Equal([]byte(got), []byte(admin))
	authorized := isAdmin
	if !authorized && bound && m.broker.TokenDirectory != "" {
		raw, err := os.ReadFile(filepath.Join(m.broker.TokenDirectory, ns))
		want := strings.TrimSpace(string(raw))
		authorized = err == nil && want != "" && hmac.Equal([]byte(got), []byte(want))
	}
	if !bearer || !authorized || !bound || admin == "" {
		http.Error(w, "workspace authorization required", http.StatusUnauthorized)
		return
	}
	var t Tenant
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&t) != nil || dec.Decode(new(any)) != io.EOF || (t.Namespace != "" && t.Namespace != ns) {
		http.Error(w, "invalid workspace configuration", http.StatusBadRequest)
		return
	}
	if !isAdmin && len(t.Mapping) == 0 {
		http.Error(w, "workspace token requires field mappings", http.StatusBadRequest)
		return
	}
	t.Namespace = ns
	if err := m.Upsert(r.Context(), t); err != nil {
		http.Error(w, "workspace configuration rejected", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// authorize wraps the API with bearer-token authentication. The zero token
// (unset) rejects every request: the driver only starts the listener after
// loading a non-empty token file, and tests set one explicitly.
func (m *Manager) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		want := m.adminToken
		m.mu.RUnlock()
		if want == "" {
			http.Error(w, "admin API is not authenticated", http.StatusUnauthorized)
			return
		}
		got, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !bearer || !hmac.Equal([]byte(got), []byte(want)) {
			http.Error(w, "invalid admin token", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
