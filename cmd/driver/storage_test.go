package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestPostgresDSNSecretFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "..data-dsn")
	const dsn = "postgres://bridge:password@database.example/bridge?sslmode=require"
	if err := os.WriteFile(target, []byte(dsn), 0o400); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "dsn")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	value, err := readSecretString(link)
	if err != nil || value != dsn {
		t.Fatalf("read DSN secret = %q, %v", value, err)
	}
	for name, data := range map[string][]byte{
		"empty":   nil,
		"newline": []byte(dsn + "\n"),
		"nul":     []byte(dsn + "\x00"),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dsn")
			if err := os.WriteFile(path, data, 0o400); err != nil {
				t.Fatal(err)
			}
			if _, err := readSecretString(path); err == nil || strings.Contains(err.Error(), dsn) || strings.Contains(err.Error(), path) {
				t.Fatalf("unsafe DSN result: %v", err)
			}
		})
	}
}

func TestPostgresDSNSecretFileRejectsFIFOWithoutBlocking(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "dsn")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := readSecretString(path)
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("FIFO DSN read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO DSN read blocked")
	}
}

func TestPostgresConnectionErrorRedactsDSN(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	kek := filepath.Join(dir, "kek")
	if err := os.WriteFile(kek, bytes.Repeat([]byte{1}, 32), 0o400); err != nil {
		t.Fatal(err)
	}
	const canary = "POSTGRES_PASSWORD_CANARY"
	dsnFile := filepath.Join(dir, "dsn")
	if err := os.WriteFile(dsnFile, []byte("postgres://bridge:"+canary+"@127.0.0.1:1/bridge?sslmode=disable"), 0o400); err != nil {
		t.Fatal(err)
	}
	cfg := config.Storage{
		Backend: "postgres", Postgres: config.Postgres{DSNFile: dsnFile},
		Encryption: config.Encryption{KEKFile: kek, KEKID: "v1"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, _, err := openStorage(ctx, cfg, false)
	if err == nil || strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), dsnFile) {
		t.Fatalf("postgres error leaked DSN: %v", err)
	}
}

func TestStorageStartupAndRestart(t *testing.T) {
	t.Parallel()
	cfg := startupConfig(t, "http://127.0.0.1:1", false)
	logger := slog.New(slog.DiscardHandler)
	request := &pb.StoreCredentialRequest{
		Workspace: "default", ProviderId: "sandbox-id", Provider: "sandbox-ssh-sandbox-id",
		CredentialKey: "SSH_HOST_PRIVATE_KEY", Value: "retained-host-key", ObjectId: "candidate",
	}
	start := func() (pb.CredentialDriverClient, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		done := make(chan error, 1)
		go func() { done <- serve(ctx, cfg, logger) }()
		eventually(t, func() bool {
			probe, stop := context.WithTimeout(ctx, 30*time.Millisecond)
			defer stop()
			return server.Probe(probe, cfg.Server.SocketPath) == nil
		})
		conn, err := grpc.NewClient("unix://"+cfg.Server.SocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		closeServer := sync.OnceFunc(func() {
			defer conn.Close()
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(time.Second):
				t.Error("server did not stop")
			}
		})
		t.Cleanup(closeServer)
		return pb.NewCredentialDriverClient(conn), closeServer
	}
	first, stop := start()
	stored, err := first.StoreCredential(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	second, stop := start()
	resolved, err := second.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
		RequestId: "identity", Workspace: request.Workspace, ProviderId: request.ProviderId,
		Provider: request.Provider, CredentialKey: request.CredentialKey, Handle: stored.Handle,
	}}})
	if err != nil || len(resolved.Credentials) != 1 || resolved.Credentials[0].Value != request.Value {
		t.Fatalf("managed handle did not survive restart: %v", err)
	}
	stop()
	for _, change := range []struct {
		name string
		edit func(*config.Config)
	}{
		{"wrong key ID", func(c *config.Config) { c.Storage.Encryption.KEKID = "wrong" }},
		{"missing database", func(c *config.Config) { c.Storage.SQLite.Path += ".missing" }},
		{"missing key", func(c *config.Config) { c.Storage.Encryption.KEKFile += ".missing" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			c := cfg
			change.edit(&c)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := serve(ctx, c, logger); err == nil {
				t.Fatal("served with unusable storage")
			}
			if _, err := os.Lstat(c.Server.SocketPath); !os.IsNotExist(err) {
				t.Fatal("bound socket despite unusable storage")
			}
		})
	}
}
