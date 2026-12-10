package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type logBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}
func (b *logBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.data.String() }

func startupConfig(t *testing.T, address string, failFast bool) config.Config {
	t.Helper()
	dir, err := os.MkdirTemp("", "hcv-start-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	jwt := filepath.Join(dir, "jwt")
	if err := os.WriteFile(jwt, []byte("JWT_SECRET_CANARY"), 0600); err != nil {
		t.Fatal(err)
	}
	kek := filepath.Join(dir, "kek")
	if err := os.WriteFile(kek, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	text := fmt.Sprintf("vault:\n  address: %s\n  failFast: %t\n  timeout: 50ms\n  retry:\n    initialInterval: 10ms\n    maxInterval: 20ms\n    multiplier: 2\n    jitter: 0\n  auth:\n    role: test\n    jwtPath: %s\n  allowedPrefixes: [{mount: secret, prefix: team/}]\nserver:\n  socketPath: %s\n  metricsAddress: \"\"\ncache:\n  ttl: 10ms\n  maxEntries: 2\nstorage:\n  allowManaged: true\n  sqlite: {path: %s}\n  encryption: {kekFile: %s}\n", address, failFast, jwt, filepath.Join(dir, "driver.sock"), filepath.Join(dir, "db"), kek)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	db, _, err := openStorage(t.Context(), cfg.Storage, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func startupFilesConfig(t *testing.T) (config.Config, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "hcv-file-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	kek := filepath.Join(dir, "kek")
	if err := os.WriteFile(kek, bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(dir, "token")
	if err := os.WriteFile(credential, []byte("FILE_SECRET_FIRST\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	text := fmt.Sprintf("reader:\n  backend: files\n  files:\n    mountRoots: [%s]\n    mappings:\n      - {mount: secret, path: team/service, key: pat, file: %s}\nvault:\n  allowedPrefixes: [{mount: secret, prefix: team/}]\nserver:\n  socketPath: %s\n  metricsAddress: \"\"\ncache:\n  ttl: 1h\n  maxEntries: 100\nstorage:\n  sqlite: {path: %s}\n  encryption: {kekFile: %s}\n", dir, credential, filepath.Join(dir, "driver.sock"), filepath.Join(dir, "db"), kek)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	db, _, err := openStorage(t.Context(), cfg.Storage, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return cfg, credential
}

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not recover within deadline")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestFilesReaderStartupAndRotationWithoutVault(t *testing.T) {
	cfg, credential := startupFilesConfig(t)
	logs := new(logBuffer)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewJSONHandler(logs, nil))) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	eventually(t, func() bool { return server.Probe(t.Context(), cfg.Server.SocketPath) == nil })
	conn, err := grpc.NewClient("unix://"+cfg.Server.SocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)
	stored, err := client.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: "default", ProviderId: "id", Provider: "service", CredentialKey: "TOKEN",
		Value: "hcv:secret/data/team/service#pat",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(want string) {
		t.Helper()
		res, err := client.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
			RequestId: "one", Workspace: "default", ProviderId: "id", Provider: "service", CredentialKey: "TOKEN", Handle: stored.Handle,
		}}})
		if err != nil || len(res.Credentials) != 1 || res.Credentials[0].Value != want {
			t.Fatalf("resolved file credential = %+v, %v; want %q", res, err, want)
		}
	}
	resolve("FILE_SECRET_FIRST\n")
	if err := os.WriteFile(credential, []byte("FILE_SECRET_SECOND\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolve("FILE_SECRET_SECOND\n")
	if strings.Contains(logs.String(), "FILE_SECRET_") {
		t.Fatal("file credential content leaked to logs")
	}
}

func TestFailFastUnavailableDoesNotBindSocket(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errors":["BACKEND_SECRET_CANARY"]}`, http.StatusServiceUnavailable)
	}))
	defer api.Close()
	cfg := startupConfig(t, api.URL, true)
	logs := new(logBuffer)
	err := serve(t.Context(), cfg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err == nil {
		t.Fatal("failFast accepted unavailable Vault")
	}
	if _, err := os.Lstat(cfg.Server.SocketPath); !os.IsNotExist(err) {
		t.Fatal("failFast bound UDS before authenticating")
	}
	if strings.Contains(logs.String(), "BACKEND_SECRET_CANARY") || strings.Contains(err.Error(), "BACKEND_SECRET_CANARY") {
		t.Fatal("backend response leaked")
	}
}

func TestDeferredStartupRecoversAndPreservesCacheSecurity(t *testing.T) {
	var mode atomic.Int32
	mode.Store(503)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if code := int(mode.Load()); code == 503 {
			http.Error(w, `{"errors":["BACKEND_SECRET_CANARY"]}`, code)
			return
		}
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			fmt.Fprint(w, `{"auth":{"client_token":"TOKEN_SECRET_CANARY","lease_duration":3600,"renewable":true}}`)
		case "/v1/sys/health":
			fmt.Fprint(w, `{"initialized":true,"sealed":false,"standby":false}`)
		case "/v1/auth/token/lookup-self":
			fmt.Fprint(w, `{"data":{"ttl":3600}}`)
		case "/v1/secret/data/team/service":
			if code := int(mode.Load()); code == 403 || code == 404 {
				http.Error(w, `{"errors":["BACKEND_SECRET_CANARY"]}`, code)
				return
			}
			if mode.Load() == 504 {
				<-r.Context().Done()
				return
			}
			fmt.Fprint(w, `{"data":{"data":{"pat":"CREDENTIAL_SECRET_CANARY"},"metadata":{"version":1}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	cfg := startupConfig(t, api.URL, false)
	logs := new(logBuffer)
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, logger) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("driver did not join background workers")
		}
	}()
	eventually(t, func() bool {
		probe, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer stop()
		return server.Probe(probe, cfg.Server.SocketPath) == nil
	})
	conn, err := grpc.NewClient("unix://"+cfg.Server.SocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)
	stored, err := client.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: "default", ProviderId: "id", Provider: "service", CredentialKey: "TOKEN", Value: "hcv:secret/data/team/service#pat"})
	if err != nil {
		t.Fatal(err)
	}
	req := &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{RequestId: "one", Workspace: "default", ProviderId: "id", Provider: "service", CredentialKey: "TOKEN", Handle: stored.Handle}}}
	resolve := func() error {
		call, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer stop()
		res, err := client.ResolveCredentials(call, req)
		if err == nil && (len(res.Credentials) != 1 || res.Credentials[0].Value != "CREDENTIAL_SECRET_CANARY") {
			t.Error("wrong recovered credential")
		}
		return err
	}
	if err := resolve(); status.Code(err) != codes.Unavailable {
		t.Fatalf("cold outage code=%s", status.Code(err))
	}
	managed, err := client.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: "default", ProviderId: "sandbox-id", Provider: "sandbox-ssh-sandbox-id",
		CredentialKey: "SSH_HOST_PRIVATE_KEY", Value: "SSH_HOST_KEY_CANARY", ObjectId: "candidate-id",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
		RequestId: "ssh", Workspace: "default", ProviderId: "sandbox-id", Provider: "sandbox-ssh-sandbox-id",
		CredentialKey: "SSH_HOST_PRIVATE_KEY", Handle: managed.Handle,
	}}})
	if err != nil || len(res.Credentials) != 1 || res.Credentials[0].Value != "SSH_HOST_KEY_CANARY" {
		t.Fatalf("managed credential unavailable during Vault outage: %v", err)
	}
	mode.Store(200)
	eventually(t, func() bool { return resolve() == nil })
	// An expired value must not survive even a transient Vault timeout.
	time.Sleep(12 * time.Millisecond)
	mode.Store(504)
	if err := resolve(); status.Code(err) != codes.Unavailable {
		t.Fatalf("expired reference returned during outage: %v", err)
	}
	if err := server.Probe(t.Context(), cfg.Server.SocketPath); err != nil {
		t.Fatal("Vault outage broke own-service readiness")
	}
	mode.Store(200)
	eventually(t, func() bool { return resolve() == nil })
	time.Sleep(12 * time.Millisecond)
	// Explicit ACL denial invalidates cached data; later outages cannot resurrect it.
	mode.Store(403)
	if err := resolve(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ACL code=%s", status.Code(err))
	}
	mode.Store(503)
	if err := resolve(); status.Code(err) != codes.Unavailable {
		t.Fatalf("cached value survived denial: %s", status.Code(err))
	}
	mode.Store(200)
	eventually(t, func() bool { return resolve() == nil })
	time.Sleep(12 * time.Millisecond)
	mode.Store(404)
	if err := resolve(); status.Code(err) != codes.NotFound {
		t.Fatalf("deletion code=%s", status.Code(err))
	}
	mode.Store(503)
	if err := resolve(); err == nil {
		t.Fatal("cached value survived deletion")
	}
	for _, canary := range []string{"JWT_SECRET_CANARY", "TOKEN_SECRET_CANARY", "CREDENTIAL_SECRET_CANARY", "BACKEND_SECRET_CANARY", "SSH_HOST_KEY_CANARY"} {
		if strings.Contains(logs.String(), canary) {
			t.Fatal("sensitive value in structured logs")
		}
	}
}

func TestCLIConfiguredLogLevels(t *testing.T) {
	for _, tc := range []struct {
		name, configured, override string
		debug, info, invalid       bool
	}{
		{"info", "info", "", false, true, false},
		{"debug", "debug", "", true, true, false},
		{"warn", "warn", "", false, false, false},
		{"error", "error", "", false, false, false},
		{"flag enables debug", "error", "debug", true, true, false},
		{"flag suppresses debug", "debug", "warn", false, false, false},
		{"invalid flag", "info", "INVALID_LEVEL_CANARY", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := startupConfig(t, "http://127.0.0.1:1", false)
			path := filepath.Join(filepath.Dir(cfg.Vault.Auth.JWTPath), "config.yaml")
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			text = bytes.Replace(text, []byte("server:\n"), []byte("server:\n  logLevel: "+tc.configured+"\n"), 1)
			if err := os.WriteFile(path, text, 0600); err != nil {
				t.Fatal(err)
			}
			previousFlags, previousArgs := flag.CommandLine, os.Args
			t.Cleanup(func() { flag.CommandLine, os.Args = previousFlags, previousArgs })
			flag.CommandLine = flag.NewFlagSet("bridge", flag.ContinueOnError)
			os.Args = []string{"bridge", "--config", path, "--init-storage"}
			if tc.override != "" {
				os.Args = append(os.Args, "--log-level", tc.override)
			}
			var logs bytes.Buffer
			var level slog.LevelVar
			logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: &level}))
			err = run(logger, &level)
			if (err != nil) != tc.invalid {
				t.Fatalf("unexpected CLI result: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "INVALID_LEVEL_CANARY") {
				t.Fatal("invalid log level was echoed")
			}
			if strings.Contains(logs.String(), `"msg":"configuration loaded"`) != tc.debug ||
				strings.Contains(logs.String(), `"msg":"credential storage initialized"`) != tc.info {
				t.Fatalf("incorrect log filtering: %s", logs.String())
			}
		})
	}
}

func TestCAInitializationFailureLogs(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{
		{"missing CA file", "file_not_found"},
		{"invalid CA PEM", "CA bundle contains no usable certificates"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := startupConfig(t, "https://vault.example.com", false)
			cfg.Vault.TLS.CAFile = filepath.Join(t.TempDir(), "ca.crt")
			if tc.name == "invalid CA PEM" {
				if err := os.WriteFile(cfg.Vault.TLS.CAFile, []byte("PRIVATE_CA_CONTENT_CANARY"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var logs bytes.Buffer
			err := serve(t.Context(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)))
			if err == nil || !strings.Contains(logs.String(), tc.reason) ||
				!strings.Contains(logs.String(), `"tls_ca_source":"system_and_custom"`) {
				t.Fatalf("CA startup failure is not actionable: %v; %s", err, logs.String())
			}
			if strings.Contains(logs.String(), "PRIVATE_CA_CONTENT_CANARY") {
				t.Fatal("CA content leaked")
			}
		})
	}
}
