package cache

import (
	"context"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"golang.org/x/sync/semaphore"
)

const fileResolveBudgetBytes int64 = 64 << 20

type ByteBudget struct {
	semaphore *semaphore.Weighted
	capacity  int64
}

type ByteReservation struct {
	budget   *ByteBudget
	reserved int64
}

// NewFileResolveBudget creates the shared files-mode response reservation.
func NewFileResolveBudget() *ByteBudget {
	return &ByteBudget{semaphore: semaphore.NewWeighted(fileResolveBudgetBytes), capacity: fileResolveBudgetBytes}
}

func (b *ByteBudget) Acquire(ctx context.Context, bytes int64) (*ByteReservation, error) {
	if bytes < 0 || bytes > b.capacity {
		return nil, backend.ErrResourceExhausted
	}
	if bytes > 0 {
		if err := b.semaphore.Acquire(ctx, bytes); err != nil {
			return nil, err
		}
	}
	return &ByteReservation{budget: b, reserved: bytes}, nil
}

// Ensure extends a held reservation without waiting. Waiting here could deadlock
// requests that already hold budget and all need more before they can finish.
func (r *ByteReservation) Ensure(ctx context.Context, bytes int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bytes <= r.reserved {
		return nil
	}
	delta := bytes - r.reserved
	if delta > r.budget.capacity-r.reserved || !r.budget.semaphore.TryAcquire(delta) {
		return backend.ErrResourceExhausted
	}
	r.reserved = bytes
	return nil
}

func (r *ByteReservation) Release() {
	if r.reserved > 0 {
		r.budget.semaphore.Release(r.reserved)
		r.reserved = 0
	}
}
