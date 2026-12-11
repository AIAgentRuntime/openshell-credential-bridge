//go:build integration

package tests

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tenants"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// One tenant (t-itamid-os-1) owns runtime namespaces; onboarding a runtime
// through the tenant API confines it to its tenant prefix even though the
// process-wide allowlist is wider.
func TestWorkspacePrefixEnforcement(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			fmt.Fprint(w, `{"auth":{"client_token":"tok","lease_duration":3600,"renewable":true}}`)
		case "/v1/auth/token/lookup-self":
			fmt.Fprint(w, `{"data":{"ttl":3600,"renewable":true}}`)
		default:
			http.Error(w, `{"errors":["unknown route"]}`, 404)
		}
	}))
	defer api.Close()

	dir, err := os.MkdirTemp("", "hcv-wsp-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	jwtPath := filepath.Join(dir, "jwt")
	if err := os.WriteFile(jwtPath, []byte("synthetic-jwt"), 0600); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("", "hcv-wsp-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDir)
	if err := os.Chmod(socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(socketDir, "driver.sock")
	adminToken := filepath.Join(dir, "admin-token")
	if err := os.WriteFile(adminToken, []byte("test-admin-token"), 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	// Global ceiling: the whole tenant subtree, but nothing else.
	yaml := fmt.Sprintf("vault:\n  address: %s\n  auth:\n    role: fallback-role\n    jwtPath: %s\n  allowedPrefixes: [{mount: secret, prefix: \"t-itamid-os-1/\"}]\nserver:\n  socketPath: %s\n  adminAddress: \"127.0.0.1:0\"\n  adminTokenFile: %s\ncache:\n  ttl: 0s\nstorage:\n  backend: memory\n", api.URL, jwtPath, socket, adminToken)
	if err := os.WriteFile(configPath, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	vclient, err := vault.New(cfg.Vault)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := cache.New(vclient, cfg.Vault.Namespace, cache.Options{TTL: cfg.Cache.TTL, MaxEntries: cfg.Cache.MaxEntries})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := crypto.New(make([]byte, 32), "integration")
	if err != nil {
		t.Fatal(err)
	}
	store, err := gormstore.OpenMemory(t.Context(), codec.Tag("storage-key-check", "integration"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	idMgr := identity.NewManager(func(identity.Spec) (*vault.Client, error) {
		return nil, fmt.Errorf("identity unused in this test")
	}, cache.Options{})
	mgr := tenants.New(store, idEnsurer{idMgr}, identity.Spec{Address: api.URL, Mount: "kubernetes"})
	if err := mgr.Replace(t.Context(), []tenants.Tenant{{
		Namespace: "t-itamid-os-1-rt1", SA: "vault-sa", Role: "t-itamid-os-1-rt1",
		Mapping: []tenants.Entry{{
			Key: "username", Path: "/v1/secret/data/t-itamid-os-1/svc.admin.x", Rotation: "60s",
		}},
	}}); err != nil {
		t.Fatal(err)
	}

	service := driver.New(resolver, store, codec, driver.Options{
		AllowedPrefixes:   cfg.Vault.AllowedPrefixes,
		WorkspacePrefixes: mgr.WorkspacePrefixes,
	})
	logs := &safeLogs{ready: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		stopped <- server.Serve(ctx, socket, service, time.Second, slog.New(slog.NewJSONHandler(logs, nil)), nil, nil, nil)
	}()
	select {
	case <-logs.ready:
	case err := <-stopped:
		t.Fatalf("server start: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("server not ready")
	}
	defer func() {
		cancel()
		<-stopped
	}()

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)
	tryStore := func(workspace, reference string) error {
		_, err := client.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
			Workspace: workspace, ProviderId: "p", Provider: "svc", CredentialKey: "TOKEN",
			Value: reference,
		})
		return err
	}

	// Onboarded runtime inside its tenant prefix: allowed.
	if err := tryStore("t-itamid-os-1-rt1", "hcv:secret/data/t-itamid-os-1/ado#pat"); err != nil {
		t.Fatalf("onboarded workspace denied inside its prefix: %v", err)
	}
	// Another tenant's path: denied by the global ceiling for everyone.
	if err := tryStore("t-itamid-os-1-rt1", "hcv:secret/data/t-other/ado#pat"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant reference: want denied, got %v", err)
	}
	// Non-onboarded workspace: global ceiling still applies (backward compat).
	if err := tryStore("t-itamid-os-2-rt9", "hcv:secret/data/t-itamid-os-1/ado#pat"); err != nil {
		t.Fatalf("non-onboarded workspace inside ceiling denied: %v", err)
	}
}

type backendReader interface {
	Read(context.Context, string, string) (map[string]any, error)
}
type idEnsurer struct{ m *identity.Manager }

func (e idEnsurer) Ensure(ctx context.Context, spec identity.Spec) (tenants.Identity, error) {
	return e.m.Ensure(ctx, spec)
}

func (e idEnsurer) Revoke(id string) error { return e.m.Revoke(id) }
