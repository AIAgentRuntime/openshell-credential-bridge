package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var errPlannedTermination = errors.New("planned SIGTERM")

const plannedShutdownBudget = 15 * time.Second

type shutdownAbortKey struct{}

// SIGTERM permits bounded handoff; SIGINT remains immediate and can abort a
// handoff already in progress. No signal grants a new authentication identity.
func terminationContext() (context.Context, func()) {
	interrupt, stopInterrupt := signal.NotifyContext(context.Background(), syscall.SIGINT)
	parent, cancel := context.WithCancelCause(interrupt)
	ctx := context.WithValue(parent, shutdownAbortKey{}, interrupt)
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-term:
			cancel(errPlannedTermination)
		case <-ctx.Done():
		}
	}()
	return ctx, func() { signal.Stop(term); cancel(context.Canceled); stopInterrupt(); <-done }
}

// Keep the ordinary runtime available while the planned hook drains. All
// startup/ordinary cancellation still stops immediately. The hook must honor
// its context. The 15s budget leaves room for the existing 10s gRPC drain
// inside Kubernetes' default 30s termination grace.
func runtimeContext(parent context.Context, beforeStop func(context.Context)) (context.Context, context.CancelFunc) {
	if beforeStop == nil {
		return context.WithCancel(parent)
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-parent.Done():
			if errors.Is(context.Cause(parent), errPlannedTermination) {
				drain, stop := context.WithTimeout(ctx, plannedShutdownBudget)
				var stopAbort func() bool
				if abort, ok := parent.Value(shutdownAbortKey{}).(context.Context); ok {
					stopAbort = context.AfterFunc(abort, stop)
				}
				beforeStop(drain)
				if stopAbort != nil {
					stopAbort()
				}
				stop()
			}
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, func() { cancel(); <-done }
}
