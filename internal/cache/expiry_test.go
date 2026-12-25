package cache

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
)

func TestUnlimitedCacheReclaimsIdleEntriesAtFixedExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
			calls++
			return map[string]any{"key": "fixture"}, nil
		}), "workspace", Options{TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		refs := make([]backend.Reference, 600)
		for i := range refs {
			refs[i] = ref(fmt.Sprintf("path-%d", i), "key")
		}
		if _, err := r.Resolve(t.Context(), refs); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Resolve(t.Context(), refs); err != nil {
			t.Fatal(err)
		}
		if calls != 600 || r.Stats().Hit != 600 {
			t.Fatalf("default cap evicted entries: calls=%d stats=%+v", calls, r.Stats())
		}

		time.Sleep(20 * time.Second)
		wantValues(t, r, refs[:1], "fixture") // LRU hits must not postpone expiry.
		if _, err := r.Resolve(FreshContext(t.Context()), refs[1:2]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(40 * time.Second)
		synctest.Wait()
		r.mu.Lock()
		remaining, queued, paths := r.lru.Len(), r.expires.Len(), len(r.paths)
		r.mu.Unlock()
		if remaining != 1 || queued != 1 || paths != 1 {
			t.Fatalf("idle expiry retained entries: entries=%d queued=%d paths=%d", remaining, queued, paths)
		}
		wantValues(t, r, refs[1:2], "fixture") // Successful fresh read owns its later fixed expiry.
		time.Sleep(20 * time.Second)
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.lru.Len() != 0 || r.expires.Len() != 0 || len(r.paths) != 0 || r.timer != nil {
			t.Fatal("idle cache did not release all entries and stop its timer")
		}
		if calls != 601 {
			t.Fatalf("expiry cleanup performed Vault reads: %d", calls)
		}
	})
}

func TestStoppedExpiryCallbackCannotDisplaceNewTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
			return map[string]any{"key": "fixture"}, nil
		}), "workspace", Options{TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		wantValues(t, r, []backend.Reference{ref("a", "key")}, "fixture")
		r.mu.Lock()
		oldGeneration := r.timerGeneration
		r.mu.Unlock()
		r.Forget(ref("a", "key"))
		wantValues(t, r, []backend.Reference{ref("b", "key")}, "fixture")
		r.mu.Lock()
		replacement := r.timer
		r.mu.Unlock()
		r.expire(oldGeneration) // Model a stopped callback already waiting for mu.
		r.mu.Lock()
		unchanged := r.timer == replacement
		r.mu.Unlock()
		if !unchanged {
			t.Fatal("retired expiry callback displaced replacement timer")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.lru.Len() != 0 || r.timer != nil {
			t.Fatal("replacement timer failed to reap idle entry")
		}
	})
}

func TestCloseDiscardsPendingCacheFill(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	r, err := New(readFunc(func(_ context.Context, _, path string) (map[string]any, error) {
		if path == "seed" {
			return map[string]any{"key": "fixture"}, nil
		}
		close(started)
		<-release
		return map[string]any{"key": "fixture"}, nil
	}), "workspace", Options{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	wantValues(t, r, []backend.Reference{ref("seed", "key")}, "fixture")
	done := make(chan error, 1)
	go func() { _, err := r.Resolve(t.Context(), []backend.Reference{ref("a", "key")}); done <- err }()
	<-started
	r.Close()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lru.Len() != 0 || r.expires.Len() != 0 || r.timer != nil || len(r.gates) != 0 {
		t.Fatal("retired cache retained an in-flight snapshot or timer")
	}
}

func TestUnlimitedCacheConcurrentFillForgetAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
			return map[string]any{"key": "fixture"}, nil
		}), "workspace", Options{TTL: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var wg sync.WaitGroup
		for i := range 400 {
			wg.Go(func() {
				refs := []backend.Reference{ref(fmt.Sprintf("path-%d", i), "key")}
				for range 3 {
					if _, err := r.Resolve(t.Context(), refs); err != nil {
						t.Error(err)
					}
					r.Forget(refs[0])
					if _, err := r.Resolve(FreshContext(t.Context()), refs); err != nil {
						t.Error(err)
					}
				}
			})
		}
		wg.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.lru.Len() != 0 || r.expires.Len() != 0 || len(r.paths) != 0 || len(r.gates) != 0 || r.timer != nil {
			t.Fatal("concurrent cache operations leaked entries, gates or timer")
		}
	})
}
