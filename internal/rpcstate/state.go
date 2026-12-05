// Package rpcstate tracks per-RPC cleanup until gRPC reports completion.
package rpcstate

import (
	"context"
	"sync"

	"google.golang.org/grpc/stats"
)

type contextKey struct{}

type callState struct {
	mu       sync.Mutex
	ended    bool
	releases []func()
}

// RegisterRelease attaches cleanup to the current gRPC call. It returns false
// for non-gRPC callers, which must release the resource themselves.
func RegisterRelease(ctx context.Context, release func()) bool {
	state, ok := ctx.Value(contextKey{}).(*callState)
	if !ok {
		return false
	}
	state.mu.Lock()
	if state.ended {
		state.mu.Unlock()
		release()
		return true
	}
	state.releases = append(state.releases, release)
	state.mu.Unlock()
	return true
}

type handler struct{}

// NewStatsHandler releases per-RPC resources after gRPC has completed the RPC.
func NewStatsHandler() stats.Handler { return handler{} }

func (handler) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return context.WithValue(ctx, contextKey{}, &callState{})
}

func (handler) HandleRPC(ctx context.Context, rpcStats stats.RPCStats) {
	if _, ok := rpcStats.(*stats.End); !ok {
		return
	}
	state, ok := ctx.Value(contextKey{}).(*callState)
	if !ok {
		return
	}
	state.mu.Lock()
	if state.ended {
		state.mu.Unlock()
		return
	}
	state.ended = true
	releases := state.releases
	state.releases = nil
	state.mu.Unlock()
	for _, release := range releases {
		release()
	}
}

func (handler) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }
func (handler) HandleConn(context.Context, stats.ConnStats)                       {}
