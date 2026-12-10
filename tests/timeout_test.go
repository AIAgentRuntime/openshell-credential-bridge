//go:build integration

package tests

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
)

func TestVaultOperationTimeoutFailsWithoutCancelingCaller(t *testing.T) {
	var slow atomic.Bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			fmt.Fprint(w, `{"auth":{"client_token":"synthetic-token","lease_duration":3600}}`)
		case "/v1/secret/data/service":
			if slow.Load() {
				<-r.Context().Done()
				return
			}
			fmt.Fprint(w, `{"data":{"data":{"pat":"cached-value"},"metadata":{"version":1}}}`)
		default:
			http.Error(w, `{"errors":["unknown route"]}`, 404)
		}
	}))
	defer api.Close()
	jwt := filepath.Join(t.TempDir(), "jwt")
	if err := os.WriteFile(jwt, []byte("synthetic-jwt"), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := vault.New(config.Vault{Address: api.URL, Timeout: 100 * time.Millisecond, Auth: config.Auth{Method: "kubernetes", Mount: "kubernetes", Role: "test", JWTPath: jwt}})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := cache.New(client, "", cache.Options{TTL: time.Nanosecond, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	refs := []backend.Reference{{Mount: "secret", Path: "service", Key: "pat"}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := resolver.Resolve(ctx, refs); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Microsecond)
	slow.Store(true)
	values, err := resolver.Resolve(ctx, refs)
	if !errors.Is(err, backend.ErrTransient) || values != nil {
		t.Fatalf("expired value or unexpected Vault timeout error: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("backend timeout canceled caller")
	}
}
