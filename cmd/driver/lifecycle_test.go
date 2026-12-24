package main

import (
	"context"
	credentials "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestPlannedTerminationKeepsRuntimeAliveUntilDrainCompletes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, terminate := context.WithCancelCause(t.Context())
		entered := make(chan struct{})
		release := make(chan struct{})
		ctx, stop := runtimeContext(parent, func(context.Context) { close(entered); <-release })
		defer stop()
		terminate(errPlannedTermination)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("RED: SIGTERM closed UDS/runtime before pending delivery could drain")
		}
		select {
		case <-entered:
		default:
			t.Fatal("planned drain not started")
		}
		close(release)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("runtime remained open after drain")
		}
	})
}
func TestNonPlannedCancellationDoesNotWaitForDrain(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	called := false
	ctx, stop := runtimeContext(parent, func(context.Context) { called = true })
	defer stop()
	cancel()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("ordinary cancellation did not stop runtime")
	}
	if called {
		t.Fatal("non-SIGTERM used planned drain")
	}
}

func TestPlannedTerminationBudgetAndAbort(t *testing.T) {
	for _, abortEarly := range []bool{false, true} {
		t.Run(map[bool]string{false: "budget", true: "SIGINT abort"}[abortEarly], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				abort, cancelAbort := context.WithCancel(t.Context())
				defer cancelAbort()
				base, terminate := context.WithCancelCause(context.WithValue(t.Context(), shutdownAbortKey{}, abort))
				entered := make(chan struct{})
				ctx, stop := runtimeContext(base, func(drain context.Context) { close(entered); <-drain.Done() })
				defer stop()
				terminate(errPlannedTermination)
				synctest.Wait()
				<-entered
				if ctx.Err() != nil {
					t.Fatal("planned drain cancelled immediately")
				}
				if abortEarly {
					cancelAbort()
					synctest.Wait()
				} else {
					time.Sleep(plannedShutdownBudget - time.Nanosecond)
					synctest.Wait()
					if ctx.Err() != nil {
						t.Fatal("budget ended early")
					}
					time.Sleep(time.Nanosecond)
					synctest.Wait()
				}
				if ctx.Err() == nil {
					t.Fatal("drain ignored cancellation/budget")
				}
			})
		})
	}
}
func TestRuntimeStopCancelsOngoingDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, terminate := context.WithCancelCause(t.Context())
		entered := make(chan struct{})
		ctx, stop := runtimeContext(parent, func(drain context.Context) { close(entered); <-drain.Done() })
		terminate(errPlannedTermination)
		synctest.Wait()
		<-entered
		stop()
		if ctx.Err() == nil {
			t.Fatal("runtime stop failed")
		}
	})
}

type lifecycleService struct {
	credentials.UnimplementedCredentialDriverServer
}

func (*lifecycleService) ResolveCredentials(context.Context, *credentials.ResolveCredentialsRequest) (*credentials.ResolveCredentialsResponse, error) {
	return &credentials.ResolveCredentialsResponse{}, nil
}
func TestPlannedTerminationContinuesNewUDSRequestsDuringDrain(t *testing.T) {
	parent, terminate := context.WithCancelCause(t.Context())
	entered := make(chan struct{})
	release := make(chan struct{})
	ctx, stop := runtimeContext(parent, func(drain context.Context) {
		close(entered)
		select {
		case <-release:
		case <-drain.Done():
		}
	})
	defer stop()
	ready := make(chan struct{})
	served := make(chan error, 1)
	dir, err := os.MkdirTemp("/tmp", "ocb-life-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	socket := filepath.Join(dir, "driver.sock")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	go func() {
		served <- server.Serve(ctx, socket, &lifecycleService{}, time.Second, logger, nil, observe.New(logger), func() { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-served:
		t.Fatal("UDS startup failed", err)
	case <-time.After(2 * time.Second):
		t.Fatal("UDS not ready")
	}
	terminate(errPlannedTermination)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("drain not started")
	}
	// This connection and request start AFTER SIGTERM, not as an in-flight RPC
	// covered by gRPC GracefulStop. The normal UDS must remain usable.
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	requestCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := credentials.NewCredentialDriverClient(conn).ResolveCredentials(requestCtx, &credentials.ResolveCredentialsRequest{}, grpc.WaitForReady(true)); err != nil {
		t.Fatal("new UDS Resolve rejected during planned drain", err)
	}
	close(release)
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UDS did not finish after drain")
	}
}
