package cache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func TestFileBudgetWaitsForRelease(t *testing.T) {
	budget := NewFileResolveBudget()
	holder, err := budget.Acquire(t.Context(), fileResolveBudgetBytes)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan *ByteReservation, 1)
	go func() {
		reservation, err := budget.Acquire(t.Context(), 1)
		if err == nil {
			acquired <- reservation
		}
	}()
	select {
	case <-acquired:
		t.Fatal("initial budget acquisition did not wait")
	case <-time.After(10 * time.Millisecond):
	}
	holder.Release()
	select {
	case reservation := <-acquired:
		reservation.Release()
	case <-time.After(time.Second):
		t.Fatal("initial budget acquisition did not resume after release")
	}
}

func TestFileBudgetCancellation(t *testing.T) {
	budget := NewFileResolveBudget()
	reservation, err := budget.Acquire(t.Context(), fileResolveBudgetBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Release()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err = budget.Acquire(ctx, 1)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("budget acquire = %v, want deadline exceeded", err)
	}
}

func TestFileBudgetGrowthDoesNotDeadlock(t *testing.T) {
	budget := NewFileResolveBudget()
	first, err := budget.Acquire(t.Context(), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	second, err := budget.Acquire(t.Context(), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	defer second.Release()

	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, reservation := range []*ByteReservation{first, second} {
		wg.Add(1)
		go func(reservation *ByteReservation) {
			defer wg.Done()
			<-start
			results <- reservation.Ensure(t.Context(), 64<<20)
		}(reservation)
	}
	close(start)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reservation growth deadlocked")
	}
	close(results)
	for err := range results {
		if !errors.Is(err, backend.ErrResourceExhausted) {
			t.Errorf("reservation growth = %v, want resource exhausted", err)
		}
	}
}

func TestFileBudgetGrowthFailureReleasesHeldBudget(t *testing.T) {
	budget := NewFileResolveBudget()
	first, err := budget.Acquire(t.Context(), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	second, err := budget.Acquire(t.Context(), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Ensure(t.Context(), 64<<20); !errors.Is(err, backend.ErrResourceExhausted) {
		t.Fatalf("reservation growth = %v, want resource exhausted", err)
	}
	first.Release()
	third, err := budget.Acquire(t.Context(), 32<<20)
	if err != nil {
		t.Fatalf("budget acquire after failed growth = %v", err)
	}
	third.Release()
	second.Release()
}

func TestFileBudgetGrowthHonorsCancellation(t *testing.T) {
	budget := NewFileResolveBudget()
	reservation, err := budget.Acquire(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Release()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := reservation.Ensure(ctx, 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("reservation growth = %v, want canceled", err)
	}
}
