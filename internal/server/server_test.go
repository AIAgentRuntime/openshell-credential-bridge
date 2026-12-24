package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	ext "github.com/AIAgentRuntime/openshell-credential-bridge/gen/extension/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hcv-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "driver.sock")
}

func TestSocketProtection(t *testing.T) {
	t.Parallel()
	path := socketPath(t)
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0660 {
		t.Fatalf("socket mode=%o", info.Mode().Perm())
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("replaced live socket")
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal("live socket lost")
	}
	conn.Close()
}

func TestUnsafeAndStaleSocket(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"file", "symlink", "public-directory", "symlink-directory", "relative"} {
		t.Run(kind, func(t *testing.T) {
			path := socketPath(t)
			switch kind {
			case "file":
				if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("missing-target", path); err != nil {
					t.Fatal(err)
				}
			case "public-directory":
				if err := os.Chmod(filepath.Dir(path), 0755); err != nil {
					t.Fatal(err)
				}
			case "symlink-directory":
				link := filepath.Join(filepath.Dir(path), "link")
				if err := os.Symlink(filepath.Dir(path), link); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(link, "driver.sock")
			case "relative":
				path = "relative.sock"
			}
			if l, err := Listen(path); err == nil {
				l.Close()
				t.Fatal("unsafe path accepted")
			}
			if kind == "file" {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != "keep" {
					t.Fatal("unrelated file modified")
				}
			}
		})
	}
	path := socketPath(t)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("socket was not cleaned up")
	}
}

type observedService struct {
	pb.UnimplementedCredentialDriverServer
}

func (observedService) GetCapabilities(context.Context, *pb.GetCredentialDriverCapabilitiesRequest) (*pb.GetCredentialDriverCapabilitiesResponse, error) {
	return &pb.GetCredentialDriverCapabilitiesResponse{Extension: &ext.PeerMetadata{ProtocolVersion: &ext.ProtocolVersion{Major: 1}}}, nil
}

func (observedService) ResolveCredentials(_ context.Context, request *pb.ResolveCredentialsRequest) (*pb.ResolveCredentialsResponse, error) {
	const private = "role_id=private-role secret_id=private-secret token=private-token body=private-body"
	switch request.Credentials[0].CredentialKey {
	case "grpc-error":
		return nil, status.Error(codes.Unavailable, private)
	case "raw-error":
		return nil, errors.New(private)
	default:
		return &pb.ResolveCredentialsResponse{}, nil
	}
}

func TestServeObservesRPCsWithoutCredentialLogs(t *testing.T) {
	t.Parallel()
	path := socketPath(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	observer := observe.New(logger)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	ready := make(chan error, 1)
	var callbacks atomic.Int64
	var serveErr error
	go func() {
		defer close(done)
		serveErr = Serve(ctx, path, observedService{}, time.Second, logger, observer, func() {
			callbacks.Add(1)
			info, err := os.Stat(path)
			if err != nil {
				ready <- err
				return
			}
			if info.Mode().Perm() != 0660 {
				ready <- errors.New("ready callback ran before socket protection")
				return
			}
			conn, err := net.DialTimeout("unix", path, time.Second)
			if err == nil {
				conn.Close()
			}
			ready <- err
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			if serveErr != nil {
				t.Errorf("Serve: %v", serveErr)
			}
		case <-time.After(2 * time.Second):
			t.Error("credential server did not stop")
		}
	})
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-done:
		t.Fatalf("Serve stopped before ready: %v", serveErr)
	case <-time.After(2 * time.Second):
		t.Fatal("credential server did not become ready")
	}
	conn, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)
	callCtx, stopCalls := context.WithTimeout(t.Context(), 2*time.Second)
	defer stopCalls()
	if err := Probe(callCtx, path); err != nil {
		t.Fatal(err)
	}

	// Every ordinary method keeps safe method/status/duration diagnostics, with
	// no process-lifetime cache counters (including the health capability RPC).
	_, _ = client.StoreCredential(callCtx, &pb.StoreCredentialRequest{})
	_, _ = client.DeleteCredential(callCtx, &pb.DeleteCredentialRequest{})
	_, _ = client.ListCredentials(callCtx, &pb.ListCredentialsRequest{})
	for _, tc := range []struct {
		name string
		code codes.Code
	}{
		{"grpc-error", codes.Unavailable},
		{"raw-error", codes.Unknown},
		{"success", codes.OK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.ResolveCredentials(callCtx, &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
				RequestId: "private-request-id", Provider: "private-provider", CredentialKey: tc.name,
				Workspace: "private-workspace", ProviderId: "private-provider-id",
			}}})
			if status.Code(err) != tc.code {
				t.Fatalf("ResolveCredentials code = %v, want %v", status.Code(err), tc.code)
			}
		})
	}
	// Credential failures do not change the driver's own socket health.
	if err := Probe(callCtx, path); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("credential server did not stop")
	}
	if callbacks.Load() != 1 {
		t.Errorf("ready callbacks = %d, want 1", callbacks.Load())
	}
	for _, private := range []string{
		"cache_hit", "cache_miss",
		"private-role", "private-secret", "private-token", "private-body",
		"private-request-id", "private-provider", "private-workspace",
	} {
		if strings.Contains(logs.String(), private) {
			t.Errorf("logs contain %q", private)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if !json.Valid([]byte(line)) {
			t.Errorf("invalid JSON log: %q", line)
		}
	}
	for _, code := range []string{"Unavailable", "Unknown", "OK"} {
		if !strings.Contains(logs.String(), `"rpc":"ResolveCredentials","code":"`+code+`"`) {
			t.Errorf("missing safe RPC log for %s", code)
		}
	}

	for _, method := range []string{"GetCapabilities", "StoreCredential", "DeleteCredential", "ListCredentials"} {
		if !strings.Contains(logs.String(), `"rpc":"`+method+`"`) {
			t.Errorf("missing safe RPC method %s", method)
		}
	}
	response := httptest.NewRecorder()
	observer.ServeHTTP(response, httptest.NewRequest("GET", "/metrics", nil))
	for _, metric := range []string{
		`openshell_hcv_operations_total{operation="resolve",result="success"} 1`,
		`openshell_hcv_operations_total{operation="resolve",result="error"} 2`,
		`openshell_hcv_operation_duration_seconds_count{operation="resolve",result="success"} 1`,
		`openshell_hcv_operation_duration_seconds_count{operation="resolve",result="error"} 2`,
	} {
		if !strings.Contains(response.Body.String(), metric+"\n") {
			t.Errorf("missing resolve metric %s", metric)
		}
	}
}

func TestServeDoesNotSignalReadyWhenBindFails(t *testing.T) {
	t.Parallel()
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	err := Serve(t.Context(), path, observedService{}, time.Second, nil, nil, func() { called = true })
	if err == nil || called {
		t.Fatalf("Serve = %v, ready = %t; want bind failure without readiness", err, called)
	}
}
