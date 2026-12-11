package tenants

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

// Handler exposes the management API:
//
//	PUT    /api/v1/tenants           body: []Tenant  (full replace, persists to store)
//	DELETE /api/v1/tenants/{ns}      remove one tenant (identity revoked, values dropped)
//	GET    /api/v1/tenants           configured tenants (tokens redacted)
//	GET    /api/v1/values            current in-memory values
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
		if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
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
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}