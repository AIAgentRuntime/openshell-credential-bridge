//go:build integration

package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type safeLogs struct {
	sync.Mutex
	data  bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func (l *safeLogs) Write(p []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	n, err := l.data.Write(p)
	if bytes.Contains(p, []byte("credential driver listening")) {
		l.once.Do(func() { close(l.ready) })
	}
	return n, err
}
func (l *safeLogs) String() string { l.Lock(); defer l.Unlock(); return l.data.String() }

func TestUDSToVaultLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name, mount, path, prefix, field string
	}{
		{"single mount", "secret", "team/service", "team/", "pat"},
		{"nested mount", "12345/global/app/kv", "key", "key", "key"},
		{"empty prefix", "12345/global/app/kv", "key", "", "key"},
		{"star prefix", "12345/global/app/kv", "key", "*", "key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testUDSToVaultLifecycle(t, tc.mount, tc.path, tc.prefix, tc.field)
		})
	}
}

func testUDSToVaultLifecycle(t *testing.T, mount, path, prefix, field string) {
	var mu sync.Mutex
	logins, reads, writes := 0, 0, 0
	value := "credential-sentinel-do-not-log"
	forbidden := false
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Vault-Namespace") != "tenant-a" {
			http.Error(w, `{"errors":["namespace missing"]}`, 400)
			return
		}
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			logins++
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["role"] != "tenant-role" || body["jwt"] != "synthetic-jwt" {
				http.Error(w, `{"errors":["bad login"]}`, 400)
				return
			}
			fmt.Fprint(w, `{"auth":{"client_token":"token-sentinel-do-not-log","lease_duration":3600,"renewable":true}}`)
		case "/v1/auth/token/lookup-self":
			fmt.Fprint(w, `{"data":{"ttl":3600,"renewable":true}}`)
		case "/v1/" + mount + "/data/" + path:
			if r.Method != "GET" {
				writes++
				http.Error(w, `{"errors":["write forbidden"]}`, 405)
				return
			}
			reads++
			if r.Header.Get("X-Vault-Token") != "token-sentinel-do-not-log" {
				http.Error(w, `{"errors":["invalid token"]}`, 403)
				return
			}
			if forbidden {
				http.Error(w, `{"errors":["private-backend-error-sentinel"]}`, 403)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{field: value, "username": "service-user", "unrelated": "unrequested-secret"}, "metadata": map[string]any{"version": 1}}})
		default:
			http.Error(w, `{"errors":["unknown route"]}`, 404)
		}
	}))
	defer api.Close()
	dir, err := os.MkdirTemp("", "hcv-it-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	jwtPath := filepath.Join(dir, "jwt")
	if err := os.WriteFile(jwtPath, []byte("synthetic-jwt"), 0600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "driver.sock")
	configPath := filepath.Join(dir, "config.yaml")
	yaml := fmt.Sprintf("vault:\n  address: %s\n  namespace: tenant-a\n  auth:\n    role: tenant-role\n    jwtPath: %s\n  allowedPrefixes: [{mount: %s, prefix: %q}]\nserver:\n  socketPath: %s\ncache:\n  ttl: 0s\nstorage:\n  allowManaged: true\n", api.URL, jwtPath, mount, prefix, socket)
	if err := os.WriteFile(configPath, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := vault.New(cfg.Vault)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := cache.New(backend, cfg.Vault.Namespace, cache.Options{TTL: cfg.Cache.TTL, MaxEntries: cfg.Cache.MaxEntries})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := crypto.New(make([]byte, 32), "integration")
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "bridge.db")
	db, err := gormstore.Open(t.Context(), dbPath, codec.Tag("storage-key-check", "integration"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	service := driver.New(resolver, db, codec, driver.Options{AllowedPrefixes: cfg.Vault.AllowedPrefixes, AllowManaged: cfg.Storage.AllowManaged})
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
		select {
		case err := <-stopped:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("server did not stop")
		}
	}()
	if err := server.Probe(t.Context(), socket); err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)
	store := func(key, reference string) *model.CredentialHandle {
		t.Helper()
		resp, err := client.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "tenant", ProviderId: "provider-id", Provider: "service", CredentialKey: key, Value: reference})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Handle
	}
	pat := store("TOKEN", "hcv:"+mount+"/data/"+path+"#"+field)
	user := store("USER", "hcv:"+mount+"/data/"+path+"#username")
	managed := store("LOCAL", "sqlite-managed-canary")
	mu.Lock()
	initialIO := logins + reads + writes
	mu.Unlock()
	if initialIO != 0 {
		t.Fatal("Store made backend calls")
	}
	request := &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{
		{RequestId: "1", Workspace: "tenant", ProviderId: "provider-id", Provider: "service", CredentialKey: "TOKEN", Handle: pat},
		{RequestId: "local", Workspace: "tenant", ProviderId: "provider-id", Provider: "service", CredentialKey: "LOCAL", Handle: managed},
		{RequestId: "2", Workspace: "tenant", ProviderId: "provider-id", Provider: "service", CredentialKey: "USER", Handle: user},
	}}
	resp, err := client.ResolveCredentials(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Credentials) != 3 || resp.Credentials[0].Value != value ||
		resp.Credentials[1].Value != "sqlite-managed-canary" || resp.Credentials[1].RequestId != "local" ||
		resp.Credentials[2].Value != "service-user" || resp.Credentials[0].RequestId != "1" {
		t.Fatal("incorrect batch response")
	}
	mu.Lock()
	firstReads, firstLogins := reads, logins
	value = "rotated-credential-sentinel"
	mu.Unlock()
	if firstReads != 1 || firstLogins != 1 {
		t.Fatalf("reads=%d logins=%d", firstReads, firstLogins)
	}
	resp, err = client.ResolveCredentials(t.Context(), request)
	if err != nil || resp.Credentials[0].Value != "rotated-credential-sentinel" {
		t.Fatalf("rotation failed: %v", err)
	}
	mu.Lock()
	forbidden = true
	mu.Unlock()
	resp, err = client.ResolveCredentials(t.Context(), request)
	if status.Code(err) != codes.PermissionDenied || resp != nil {
		t.Fatalf("ACL code=%v", status.Code(err))
	}
	outsidePathCode := codes.PermissionDenied
	if prefix == "" || prefix == "*" {
		outsidePathCode = codes.OK
	}
	for _, invalid := range []struct {
		value string
		code  codes.Code
	}{
		{"hcv:secret/team/service#x", codes.InvalidArgument},
		{"hcv:secret/metadata/team/service#x", codes.InvalidArgument},
		{"hcv:secret/data/team/../other#x", codes.InvalidArgument},
		{"hcv:secret/data/team-other/service#x", codes.PermissionDenied},
		{"hcv:other/data/team/service#x", codes.PermissionDenied},
		{"hcv:" + mount + "/data/outside/key#x", outsidePathCode},
		{"hcv:" + mount + "-other/data/" + path + "#x", codes.PermissionDenied},
	} {
		if _, err := client.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
			Workspace: "tenant", ProviderId: "provider-id", Provider: "service",
			CredentialKey: "TOKEN", Value: invalid.value,
		}); status.Code(err) != invalid.code {
			t.Fatalf("invalid/out-of-scope reference code=%v, want %v", status.Code(err), invalid.code)
		}
	}
	request.Credentials[0].Workspace = "foreign"
	if _, err := client.ResolveCredentials(t.Context(), request); status.Code(err) != codes.PermissionDenied {
		t.Fatal("cross-workspace replay accepted")
	}
	for range 2 {
		if _, err := client.DeleteCredential(t.Context(), &pb.DeleteCredentialRequest{Workspace: "tenant", ProviderId: "provider-id", Provider: "service", CredentialKey: "TOKEN", Handle: pat}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.ListCredentials(t.Context(), &pb.ListCredentialsRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatal("Vault listing enabled")
	}
	mu.Lock()
	writeCount := writes
	mu.Unlock()
	if writeCount != 0 {
		t.Fatal("backend was modified")
	}
	text := logs.String()
	for _, secret := range []string{"credential-sentinel-do-not-log", "rotated-credential-sentinel", "token-sentinel-do-not-log", "sqlite-managed-canary", "private-backend-error-sentinel", "unrequested-secret", "synthetic-jwt"} {
		if strings.Contains(text, secret) {
			t.Fatal("sensitive material leaked into logs")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "bridge.db") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"credential-sentinel-do-not-log", "rotated-credential-sentinel", "sqlite-managed-canary"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("credential value written to SQLite files")
			}
		}
	}
}
