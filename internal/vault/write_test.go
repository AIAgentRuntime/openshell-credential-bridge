package vault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWriteFieldUsesKVV2PatchAndDoesNotReadOrOverwriteOtherFields(t *testing.T) {
	var patched map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/custom/kubernetes/login":
			authJSON(t, w, "vault-token", 3600, true)
		case "/v1/secret/data/tokens/service":
			if r.Method != http.MethodPatch {
				t.Fatalf("method = %s, want PATCH", r.Method)
			}
			if err := json.NewDecoder(r.Body).Decode(&patched); err != nil {
				t.Fatal(err)
			}
			writeJSON(t, w, http.StatusOK, map[string]any{"data": map[string]any{"data": map[string]any{"access_token": "ignored-response"}}})
		default:
			t.Fatalf("unexpected Vault path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	cfg := testConfig(t, server.URL)
	cfg.Auth.Role = "writer"
	client := newClient(t, cfg)
	if err := client.WriteField(t.Context(), "secret", "tokens/service", "access_token", "token-value"); err != nil {
		t.Fatal(err)
	}
	outer, ok := patched["data"].(map[string]any)
	if !ok {
		t.Fatalf("patch body = %#v", patched)
	}
	if outer["access_token"] != "token-value" {
		t.Fatalf("patch body = %#v", patched)
	}
	if len(outer) != 1 {
		t.Fatalf("patch contained unrelated fields: %#v", outer)
	}
}
