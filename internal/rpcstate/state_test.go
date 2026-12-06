package rpcstate

import (
	"context"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/stats"
)

func TestReleaseRunsAtRPCEnd(t *testing.T) {
	var releases atomic.Int32
	handler := NewStatsHandler()
	ctx := handler.TagRPC(context.Background(), nil)
	if !RegisterRelease(ctx, func() { releases.Add(1) }) {
		t.Fatal("release was not registered")
	}
	if got := releases.Load(); got != 0 {
		t.Fatalf("release before RPC end = %d", got)
	}
	handler.HandleRPC(ctx, &stats.OutPayload{})
	if got := releases.Load(); got != 0 {
		t.Fatalf("release before RPC end = %d", got)
	}
	handler.HandleRPC(ctx, &stats.End{})
	if got := releases.Load(); got != 1 {
		t.Fatalf("release at RPC end = %d, want 1", got)
	}
	handler.HandleRPC(ctx, &stats.End{})
	if got := releases.Load(); got != 1 {
		t.Fatalf("release duplicated at RPC end = %d", got)
	}
}
