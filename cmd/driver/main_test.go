package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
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

func startupConfig(t *testing.T) config.Config {
	t.Helper()
	dir, err := os.MkdirTemp("", "ocb-managed-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	kek := filepath.Join(dir, "kek")
	if err := os.WriteFile(kek, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	text := fmt.Sprintf("server:\n  socketPath: %s\n  metricsAddress: ''\nstorage:\n  allowManaged: true\n  sqlite: {path: %s}\n  encryption: {kekFile: %s}\n", filepath.Join(dir, "driver.sock"), filepath.Join(dir, "db"), kek)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	store, _, err := openStorage(t.Context(), cfg.Storage, true)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	return cfg
}
func eventually(t *testing.T, check func() bool) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		if check() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition did not become true")
}
func TestManagedStartupCannotReadHCV(t *testing.T) {
	cfg := startupConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.DiscardHandler)) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	eventually(t, func() bool { return server.Probe(ctx, cfg.Server.SocketPath) == nil })
	conn, err := grpc.NewClient("unix://"+cfg.Server.SocketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)
	for _, ws := range []string{"default", "unknown", "system"} {
		_, err := client.StoreCredential(ctx, &pb.StoreCredentialRequest{Workspace: ws, ProviderId: "id", Provider: "provider", CredentialKey: "KEY", Value: "hcv:secret/data/granted#key"})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatal("ambient HCV Store allowed", err)
		}
	}
	stored, err := client.StoreCredential(ctx, &pb.StoreCredentialRequest{Workspace: "default", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", Value: "managed-fixture"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.ResolveCredentials(ctx, &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{RequestId: "read", Workspace: "default", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", Handle: stored.Handle}}})
	if err != nil || out.Credentials[0].Value != "managed-fixture" {
		t.Fatal("managed flow changed", err)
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
			cfg := startupConfig(t)
			path := filepath.Join(filepath.Dir(cfg.Storage.Encryption.KEKFile), "config.yaml")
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
