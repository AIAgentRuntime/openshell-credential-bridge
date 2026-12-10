package vault

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
)

// The prefix in vault.address must reach every request, including the login,
// because the SDK joins addr.Path ahead of the /v1 it adds itself.
func TestAddressPrefixReachesRequests(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{},"warnings":null}`))
	}))
	defer server.Close()

	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte("projected-service-account-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := New(config.Vault{
		Address: server.URL + "/lob",
		Timeout: 2 * time.Second,
		Auth: config.Auth{
			Method: "kubernetes", Mount: "kubernetes", Role: "tenant",
			JWTPath: jwt,
		},
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	// Read authenticates first, so the login request alone proves the prefix.
	_, _ = client.Read(t.Context(), "secret", "tenant-a/db")
	if len(paths) == 0 {
		t.Fatal("the client made no request")
	}
	for _, path := range paths {
		if !strings.HasPrefix(path, "/lob/v1/") {
			t.Fatalf("request path %q lost the address prefix", path)
		}
	}
}
