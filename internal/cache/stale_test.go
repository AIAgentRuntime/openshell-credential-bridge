package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func TestExpiredReadNeverFallsBackAndRecovers(t *testing.T) {
	for _, failure := range []error{backend.ErrTransient, backend.ErrForbidden, backend.ErrNotFound, backend.ErrUnauthenticated, backend.ErrInvalidData, backend.ErrUnavailable} {
		t.Run(failure.Error(), func(t *testing.T) {
			now := time.Unix(100, 0)
			var readErr error
			calls := 0
			value := "A"
			r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
				calls++
				return map[string]any{"key": value}, readErr
			}), "ws", Options{TTL: time.Second, MaxEntries: 4})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(r.Close)
			r.now = func() time.Time { return now }
			refs := []backend.Reference{{Mount: "secret", Path: "team/a", Key: "key"}}
			if _, err := r.Resolve(t.Context(), refs); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Second)
			readErr = failure
			for range 2 {
				values, err := r.Resolve(t.Context(), refs)
				if !errors.Is(err, failure) || len(values) != 0 {
					t.Fatalf("expired fallback: %v %v", values, err)
				}
			}
			if calls != 3 {
				t.Fatal("failed expired read extended TTL")
			}
			value, readErr = "B", nil
			values, err := r.Resolve(t.Context(), refs)
			if err != nil || values[0] != "B" || calls != 4 {
				t.Fatal("fresh recovery failed", err)
			}
		})
	}
}

func TestTTLUnchangedRefreshAdvancesOnlySuccessfulFetchTime(t *testing.T) {
	now := time.Unix(100, 0)
	value, calls := "A", 0
	r, _ := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
		calls++
		return map[string]any{"key": value}, nil
	}), "ws", Options{TTL: time.Second, MaxEntries: 4})
	t.Cleanup(r.Close)
	r.now = func() time.Time { return now }
	refs := []backend.Reference{{Mount: "secret", Path: "team/a", Key: "key"}}
	for i := range 2 {
		if _, err := r.Resolve(t.Context(), refs); err != nil {
			t.Fatal(err)
		}
		if calls != i+1 {
			t.Fatal("did not read at inclusive expiry")
		}
		r.mu.Lock()
		entry := r.lru.Front().Value.(*cacheEntry)
		fetched := entry.fetchedAt
		r.mu.Unlock()
		if !fetched.Equal(now) {
			t.Fatal("unchanged data did not advance fetchedAt")
		}
		now = now.Add(time.Second - time.Nanosecond)
		if _, err := r.Resolve(t.Context(), refs); err != nil {
			t.Fatal(err)
		}
		if calls != i+1 || !entry.fetchedAt.Equal(fetched) {
			t.Fatal("cache hit extended TTL")
		}
		now = now.Add(time.Nanosecond)
	}
	value = "B"
	values, err := r.Resolve(t.Context(), refs)
	if err != nil || values[0] != "B" || calls != 3 {
		t.Fatal("changed data did not replace expired value", err)
	}
}
