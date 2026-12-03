package main

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	pb "github.com/fourhu/openshell-credential-bridge/gen/credentials/v1"
	"github.com/fourhu/openshell-credential-bridge/internal/config"
	"github.com/fourhu/openshell-credential-bridge/internal/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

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
