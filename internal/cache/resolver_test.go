package cache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

type readFunc func(context.Context, string, string) (map[string]any, error)

type fieldReadFunc func(context.Context, backend.Reference) (string, error)

type sizedFieldReadFunc struct {
	read func(context.Context, backend.Reference) (string, error)
	size int64
}

func (f sizedFieldReadFunc) FieldSize(context.Context, backend.Reference) (int64, error) {
	return f.size, nil
}

func (f sizedFieldReadFunc) ReadField(ctx context.Context, ref backend.Reference) (string, error) {
	return f.read(ctx, ref)
}

func (f sizedFieldReadFunc) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	return nil, backend.ErrUnavailable
}

func (f fieldReadFunc) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	return nil, backend.ErrUnavailable
}

func (f fieldReadFunc) ReadField(ctx context.Context, ref backend.Reference) (string, error) {
	return f(ctx, ref)
}

func (f readFunc) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	return f(ctx, mount, path)
}

type objectID struct{ mount, path string }

type memoryReader struct {
	mu      sync.Mutex
	objects map[objectID]map[string]any
	reads   map[objectID]int
	err     error
}

func newMemoryReader() *memoryReader {
	return &memoryReader{objects: make(map[objectID]map[string]any), reads: make(map[objectID]int)}
}

func (m *memoryReader) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := objectID{mount, path}
	m.reads[id]++
	if m.err != nil {
		return nil, m.err
	}
	data, ok := m.objects[id]
	if !ok {
		return nil, backend.ErrNotFound
	}
	// Fixtures replace whole immutable snapshots rather than mutating maps
	// that a reader might still be using.
	return data, nil
}

func (m *memoryReader) put(mount, path string, data map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[objectID{mount, path}] = data
}

func (m *memoryReader) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func (m *memoryReader) count(mount, path string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reads[objectID{mount, path}]
}

type testClock struct{ elapsed atomic.Int64 }

func (c *testClock) now() time.Time {
	return time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(c.elapsed.Load()))
}

func (c *testClock) advance(duration time.Duration) { c.elapsed.Add(int64(duration)) }

func testOptions() Options {
	return Options{TTL: time.Minute, MaxEntries: 16}
}

func testResolver(t *testing.T, reader backend.Reader, options Options) (*Resolver, *testClock) {
	t.Helper()
	r, err := New(reader, "/tenant/team/", options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	clock := &testClock{}
	r.now = clock.now
	return r, clock
}

func ref(path, key string) backend.Reference {
	return backend.Reference{Mount: "secret", Path: path, Key: key}
}

func wantValues(t *testing.T, r *Resolver, refs []backend.Reference, want ...string) {
	t.Helper()
	values, err := r.Resolve(t.Context(), refs)
	if err != nil || !slices.Equal(values, want) {
		t.Fatalf("Resolve = %v, %v; want %v, nil", values, err, want)
	}
}

func wantError(t *testing.T, r *Resolver, refs []backend.Reference, want error) {
	t.Helper()
	values, err := r.Resolve(t.Context(), refs)
	if values != nil || !errors.Is(err, want) {
		t.Fatalf("Resolve = %v, %v; want nil, %v", values, err, want)
	}
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		options Options
	}{
		{"negative ttl", Options{TTL: -time.Second}},
		{"negative capacity", Options{TTL: time.Minute, MaxEntries: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(newMemoryReader(), "", tc.options)
			if err == nil || r != nil {
				t.Fatalf("New = %v, %v; want nil and an error", r, err)
			}
		})
	}
	t.Run("missing reader", func(t *testing.T) {
		if r, err := New(nil, "", Options{}); err == nil || r != nil {
			t.Fatalf("New = %v, %v; want nil and an error", r, err)
		}
	})
}

func TestResolveFileBatchBudgetAllowsManySmallValues(t *testing.T) {
	t.Parallel()
	value := "short-token"
	r, err := New(sizedFieldReadFunc{
		read: func(context.Context, backend.Reference) (string, error) { return value, nil },
		size: int64(len(value)),
	}, "", Options{FileBudget: NewFileResolveBudget()})
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]backend.Reference, 65)
	for i := range refs {
		refs[i] = ref(fmt.Sprintf("path-%d", i), "token")
	}
	values, err := r.Resolve(t.Context(), refs)
	if err != nil || len(values) != len(refs) {
		t.Fatalf("Resolve = %d values, %v; want %d values, nil", len(values), err, len(refs))
	}
}

func TestResolveConcurrentGrowthDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	const requests = 8
	const refsPerRequest = 16
	value := strings.Repeat("x", 1<<20)
	firstReads := atomic.Int64{}
	readGate := make(chan struct{})
	var releaseGate sync.Once
	r, err := New(sizedFieldReadFunc{
		read: func(context.Context, backend.Reference) (string, error) {
			if firstReads.Add(1) == requests {
				releaseGate.Do(func() { close(readGate) })
			}
			<-readGate
			return value, nil
		},
		size: 1 << 19,
	}, "", Options{FileBudget: NewFileResolveBudget()})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, requests)
	for request := 0; request < requests; request++ {
		refs := make([]backend.Reference, refsPerRequest)
		for i := range refs {
			refs[i] = ref(fmt.Sprintf("request-%d-path-%d", request, i), "token")
		}
		go func(refs []backend.Reference) {
			<-start
			_, err := r.Resolve(t.Context(), refs)
			results <- err
		}(refs)
	}
	close(start)
	exhausted := 0
	for range requests {
		select {
		case err := <-results:
			if errors.Is(err, backend.ErrResourceExhausted) {
				exhausted++
			} else if err != nil {
				t.Errorf("Resolve growth = %v, want success or resource exhausted", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("concurrent reservation growth deadlocked")
		}
	}
	if exhausted == 0 {
		t.Fatal("concurrent growth did not exercise the global budget limit")
	}
}

func TestResolveChargesEachFieldBeforeReadingNext(t *testing.T) {
	t.Parallel()
	budget := NewFileResolveBudget()
	holder, err := budget.Acquire(t.Context(), 56<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	value := strings.Repeat("x", 1<<20)
	var reads atomic.Int64
	r, err := New(sizedFieldReadFunc{
		read: func(context.Context, backend.Reference) (string, error) {
			reads.Add(1)
			return value, nil
		},
		size: 1 << 19,
	}, "", Options{FileBudget: budget})
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]backend.Reference, 16)
	for i := range refs {
		refs[i] = ref(fmt.Sprintf("path-%d", i), "token")
	}
	wantError(t, r, refs, backend.ErrResourceExhausted)
	if got := reads.Load(); got >= int64(len(refs)) {
		t.Fatalf("ReadField calls = %d, want fewer than %d after growth rejection", got, len(refs))
	}
}

func TestResolveFileBatchBudgetRejectsBeforeReading(t *testing.T) {
	t.Parallel()
	var reads atomic.Int64
	budget := NewFileResolveBudget()
	value := strings.Repeat("x", 1<<20)
	r, err := New(fieldReadFunc(func(context.Context, backend.Reference) (string, error) {
		reads.Add(1)
		return value, nil
	}), "", Options{FileBudget: budget})
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]backend.Reference, 65)
	for i := range refs {
		refs[i] = ref(fmt.Sprintf("path-%d", i), "token")
	}
	wantError(t, r, refs, backend.ErrResourceExhausted)
	if got := reads.Load(); got != 0 {
		t.Fatalf("file reads before budget rejection = %d", got)
	}
}

func TestResolveFileBatchBudgetAllowsExactBoundary(t *testing.T) {
	t.Parallel()
	value := strings.Repeat("x", 1<<20)
	r, err := New(sizedFieldReadFunc{
		read: func(context.Context, backend.Reference) (string, error) { return value, nil },
		size: 1 << 20,
	}, "", Options{FileBudget: NewFileResolveBudget()})
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]backend.Reference, 16)
	for i := range refs {
		refs[i] = ref(fmt.Sprintf("path-%d", i), "token")
	}
	values, err := r.Resolve(t.Context(), refs)
	if err != nil || len(values) != len(refs) {
		t.Fatalf("Resolve = %d values, %v; want %d values, nil", len(values), err, len(refs))
	}
}

func TestResolveFileBatchBudgetCountsDuplicateValues(t *testing.T) {
	t.Parallel()
	value := strings.Repeat("x", 1<<20)
	r, err := New(fieldReadFunc(func(context.Context, backend.Reference) (string, error) {
		return value, nil
	}), "", Options{FileBudget: NewFileResolveBudget()})
	if err != nil {
		t.Fatal(err)
	}
	refs := make([]backend.Reference, 17)
	for i := 0; i < 16; i++ {
		refs[i] = ref(fmt.Sprintf("path-%d", i), "token")
	}
	refs[16] = refs[0]
	wantError(t, r, refs, backend.ErrResourceExhausted)
}

func TestResolvePreservesResourceExhaustedFieldErrors(t *testing.T) {
	t.Parallel()
	r, err := New(fieldReadFunc(func(context.Context, backend.Reference) (string, error) {
		return "", backend.ErrResourceExhausted
	}), "", Options{FileBudget: NewFileResolveBudget()})
	if err != nil {
		t.Fatal(err)
	}
	wantError(t, r, []backend.Reference{ref("path", "token")}, backend.ErrResourceExhausted)
}

func TestResolveEmptyBatch(t *testing.T) {
	t.Parallel()
	var calls atomic.Int64
	r, _ := testResolver(t, readFunc(func(context.Context, string, string) (map[string]any, error) {
		calls.Add(1)
		return nil, backend.ErrUnavailable
	}), testOptions())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, refs := range [][]backend.Reference{nil, {}} {
		values, err := r.Resolve(ctx, refs)
		if err != nil || values == nil || len(values) != 0 {
			t.Fatalf("empty Resolve = %v, %v; want empty success", values, err)
		}
	}
	if calls.Load() != 0 || r.Stats() != (Stats{}) {
		t.Fatalf("empty batch performed work: reads %d, stats %+v", calls.Load(), r.Stats())
	}
}

func TestResolveGroupsPathsAndPreservesInputOrder(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "alpha", map[string]any{"user": "alice", "token": "alpha-token"})
	reader.put("secret", "beta", map[string]any{"token": "beta-token"})
	reader.put("other", "alpha", map[string]any{"token": "other-token"})
	r, _ := testResolver(t, reader, testOptions())
	refs := []backend.Reference{
		ref("alpha", "user"), ref("beta", "token"), ref("alpha", "token"),
		ref("alpha", "user"), {Mount: "other", Path: "alpha", Key: "token"},
	}
	wantValues(t, r, refs, "alice", "beta-token", "alpha-token", "alice", "other-token")
	for _, id := range []objectID{{"secret", "alpha"}, {"secret", "beta"}, {"other", "alpha"}} {
		if got := reader.count(id.mount, id.path); got != 1 {
			t.Errorf("read count for %+v = %d, want 1", id, got)
		}
	}
}

func TestResolveRefreshesAllRequestedKeysFromOneSnapshot(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"a": "old-a", "b": "old-b", "unrelated": "old-unrelated"})
	r, _ := testResolver(t, reader, testOptions())
	wantValues(t, r, []backend.Reference{ref("app", "a")}, "old-a")
	reader.put("secret", "app", map[string]any{"a": "new-a", "b": "new-b", "unrelated": "new-unrelated"})
	// b was present in the first Vault response, but must not have been cached.
	wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "new-a", "new-b")
	wantValues(t, r, []backend.Reference{ref("app", "a")}, "new-a")
	if got := reader.count("secret", "app"); got != 2 {
		t.Fatalf("read count = %d, want 2", got)
	}
	reader.put("secret", "app", map[string]any{"a": "new-a", "b": "new-b", "unrelated": "latest-unrelated"})
	wantValues(t, r, []backend.Reference{ref("app", "unrelated")}, "latest-unrelated")
}

func TestResolveDiscoversArbitraryNewPathsAndKeys(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "initial", map[string]any{"token": "initial"})
	r, _ := testResolver(t, reader, testOptions())
	wantValues(t, r, []backend.Reference{ref("initial", "token")}, "initial")
	reader.put("secret", "initial", map[string]any{"token": "initial", "new-key": "added-key"})
	reader.put("new-mount", "arbitrary/new/path", map[string]any{"arbitrary-key": "added-path"})
	wantValues(t, r, []backend.Reference{
		ref("initial", "new-key"), {Mount: "new-mount", Path: "arbitrary/new/path", Key: "arbitrary-key"},
	}, "added-key", "added-path")
}

func TestResolveFailsWholeBatch(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "available", map[string]any{"key": "value"})
	r, _ := testResolver(t, reader, testOptions())
	wantError(t, r, []backend.Reference{ref("available", "key"), ref("missing", "key")}, backend.ErrNotFound)
}

func TestResolveZeroTTLAlwaysReadsAndNeverFallsBack(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"key": "first"})
	r, _ := testResolver(t, reader, Options{})
	refs := []backend.Reference{ref("app", "key")}
	wantValues(t, r, refs, "first")
	reader.put("secret", "app", map[string]any{"key": "second"})
	wantValues(t, r, refs, "second")
	reader.fail(backend.ErrTransient)
	wantError(t, r, refs, backend.ErrTransient)
	if got := reader.count("secret", "app"); got != 3 {
		t.Fatalf("read count = %d, want 3", got)
	}
	if got := r.Stats(); got != (Stats{Miss: 3}) {
		t.Fatalf("Stats = %+v, want 3 misses only", got)
	}
	if r.timer != nil || r.lru.Len() != 0 || r.expires.Len() != 0 || r.paths != nil || r.gates != nil {
		t.Fatal("TTL zero allocated cache state or scheduled expiry")
	}
	// Disabled caching does not impose a capacity.
	if _, err := New(reader, "", Options{MaxEntries: -1}); err != nil {
		t.Fatal(err)
	}
}

func TestResolveFreshTTLBoundaryDoesNotExtendOnHits(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"key": "old"})
	r, clock := testResolver(t, reader, testOptions())
	refs := []backend.Reference{ref("app", "key")}
	wantValues(t, r, refs, "old")
	reader.put("secret", "app", map[string]any{"key": "new"})
	clock.advance(time.Minute - time.Nanosecond)
	wantValues(t, r, refs, "old")
	if got := reader.count("secret", "app"); got != 1 {
		t.Fatalf("fresh hit read Vault: %d reads", got)
	}
	clock.advance(time.Nanosecond)
	wantValues(t, r, refs, "new")
	if got := reader.count("secret", "app"); got != 2 {
		t.Fatalf("TTL boundary did not refresh: %d reads", got)
	}
}

func TestResolveOutageHonorsTTLAndCannotBorrowAnotherKey(t *testing.T) {
	t.Parallel()
	t.Run("fresh value expires during outage", func(t *testing.T) {
		reader := newMemoryReader()
		reader.put("secret", "app", map[string]any{"key": "old"})
		r, clock := testResolver(t, reader, Options{TTL: time.Minute, MaxEntries: 1})
		refs := []backend.Reference{ref("app", "key")}
		wantValues(t, r, refs, "old")
		reader.fail(backend.ErrTransient)
		clock.advance(time.Minute - time.Nanosecond)
		wantValues(t, r, refs, "old")
		clock.advance(time.Nanosecond)
		wantError(t, r, refs, backend.ErrTransient)
	})
	t.Run("cold path", func(t *testing.T) {
		reader := newMemoryReader()
		reader.fail(backend.ErrTransient)
		r, _ := testResolver(t, reader, testOptions())
		wantError(t, r, []backend.Reference{ref("new", "key")}, backend.ErrTransient)
	})
	t.Run("cold key cannot borrow another key", func(t *testing.T) {
		reader := newMemoryReader()
		reader.put("secret", "app", map[string]any{"known": "known", "unknown": "unrequested"})
		r, clock := testResolver(t, reader, testOptions())
		wantValues(t, r, []backend.Reference{ref("app", "known")}, "known")
		clock.advance(time.Minute)
		reader.fail(backend.ErrTransient)
		wantError(t, r, []backend.Reference{ref("app", "known"), ref("app", "unknown")}, backend.ErrTransient)
	})
}

func TestResolveCapacityEvictsLeastRecentlyUsedKey(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"a": "a", "b": "b", "c": "c"})
	options := testOptions()
	options.MaxEntries = 2
	r, _ := testResolver(t, reader, options)
	wantValues(t, r, []backend.Reference{ref("app", "a")}, "a")
	wantValues(t, r, []backend.Reference{ref("app", "b")}, "b")
	wantValues(t, r, []backend.Reference{ref("app", "a")}, "a")
	wantValues(t, r, []backend.Reference{ref("app", "c")}, "c")
	reader.fail(backend.ErrTransient)
	wantError(t, r, []backend.Reference{ref("app", "b")}, backend.ErrTransient)
	wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "c")}, "a", "c")
	if got := reader.count("secret", "app"); got != 4 {
		t.Fatalf("read count = %d, want 4", got)
	}
}

func TestResolveBatchMayExceedCacheCapacity(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"a": "a", "b": "b", "c": "c"})
	options := testOptions()
	options.MaxEntries = 1
	r, _ := testResolver(t, reader, options)
	wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b"), ref("app", "c")}, "a", "b", "c")
	if got := reader.count("secret", "app"); got != 1 {
		t.Fatalf("one batch read %d times, want 1", got)
	}
}

func TestResolvePathDenialInvalidatesEveryCachedKey(t *testing.T) {
	t.Parallel()
	for _, category := range []error{backend.ErrForbidden, backend.ErrNotFound} {
		t.Run(category.Error(), func(t *testing.T) {
			reader := newMemoryReader()
			reader.put("secret", "app", map[string]any{"a": "a", "b": "b"})
			r, _ := testResolver(t, reader, testOptions())
			wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "a", "b")
			reader.fail(category)
			// An unknown key forces a refresh while both cached keys are fresh.
			wantError(t, r, []backend.Reference{ref("app", "new")}, category)
			reader.fail(backend.ErrTransient)
			wantError(t, r, []backend.Reference{ref("app", "a")}, backend.ErrTransient)
			wantError(t, r, []backend.Reference{ref("app", "b")}, backend.ErrTransient)
		})
	}
}

func TestResolveNonTransientErrorsNeverFallBackAndAreRedacted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want error
	}{
		{"permission", backend.ErrForbidden, backend.ErrForbidden},
		{"path missing", backend.ErrNotFound, backend.ErrNotFound},
		{"authentication", backend.ErrUnauthenticated, backend.ErrUnauthenticated},
		{"invalid data", backend.ErrInvalidData, backend.ErrInvalidData},
		{"tls", backend.ErrTLS, backend.ErrTLS},
		{"unavailable", backend.ErrUnavailable, backend.ErrUnavailable},
		{"deadline", context.DeadlineExceeded, context.DeadlineExceeded},
		{"unknown", errors.New("private response body"), backend.ErrUnavailable},
		{"denial beats transient", errors.Join(backend.ErrForbidden, backend.ErrTransient), backend.ErrForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := newMemoryReader()
			reader.put("secret", "app", map[string]any{"key": "old"})
			r, clock := testResolver(t, reader, testOptions())
			refs := []backend.Reference{ref("app", "key")}
			wantValues(t, r, refs, "old")
			clock.advance(time.Minute)
			reader.fail(fmt.Errorf("private SDK response: %w", tc.err))
			values, err := r.Resolve(t.Context(), refs)
			if values != nil || !errors.Is(err, tc.want) || err.Error() != tc.want.Error() {
				t.Fatalf("Resolve = %v, %v; want nil, redacted %v", values, err, tc.want)
			}
		})
	}
}

type invalidFieldCase struct {
	name    string
	value   any
	missing bool
	want    error
}

func invalidFieldCases() []invalidFieldCase {
	return []invalidFieldCase{
		{name: "missing", missing: true, want: backend.ErrNotFound},
		{name: "number", value: 123, want: backend.ErrInvalidData},
		{name: "object", value: map[string]any{"nested": "value"}, want: backend.ErrInvalidData},
		{name: "null", value: nil, want: backend.ErrInvalidData},
		{name: "empty", value: "", want: backend.ErrInvalidData},
	}
}

func TestResolveInvalidRequestedKeyIsEvictedWithoutFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range invalidFieldCases() {
		t.Run(tc.name, func(t *testing.T) {
			reader := newMemoryReader()
			reader.put("secret", "app", map[string]any{"a": "old-a", "b": "old-b"})
			r, _ := testResolver(t, reader, testOptions())
			wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "old-a", "old-b")
			data := map[string]any{"b": "old-b", "c": "new-c"}
			if !tc.missing {
				data["a"] = tc.value
			}
			reader.put("secret", "app", data)
			wantError(t, r, []backend.Reference{ref("app", "a"), ref("app", "c")}, tc.want)
			reader.fail(backend.ErrTransient)
			wantError(t, r, []backend.Reference{ref("app", "a")}, backend.ErrTransient)
			wantValues(t, r, []backend.Reference{ref("app", "b")}, "old-b")
		})
	}
}

func TestResolveRefreshInvalidatesKnownBadUnrequestedKeys(t *testing.T) {
	t.Parallel()
	for _, tc := range invalidFieldCases() {
		t.Run(tc.name, func(t *testing.T) {
			reader := newMemoryReader()
			reader.put("secret", "app", map[string]any{"a": "old-a", "b": "old-b"})
			r, _ := testResolver(t, reader, testOptions())
			wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "old-a", "old-b")
			data := map[string]any{"b": "old-b", "c": "new-c"}
			if !tc.missing {
				data["a"] = tc.value
			}
			reader.put("secret", "app", data)
			wantValues(t, r, []backend.Reference{ref("app", "c")}, "new-c")
			reader.fail(backend.ErrTransient)
			wantError(t, r, []backend.Reference{ref("app", "a")}, backend.ErrTransient)
			wantValues(t, r, []backend.Reference{ref("app", "b")}, "old-b")
		})
	}
}

func TestResolveRestartAndNamespacesHaveIndependentColdCaches(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"key": "old"})
	first, _ := testResolver(t, reader, testOptions())
	refs := []backend.Reference{ref("app", "key")}
	wantValues(t, first, refs, "old")
	reader.fail(backend.ErrTransient)
	restarted, _ := testResolver(t, reader, testOptions())
	wantError(t, restarted, refs, backend.ErrTransient)
	otherNamespace, err := New(reader, "other-tenant", testOptions())
	if err != nil {
		t.Fatal(err)
	}
	wantError(t, otherNamespace, refs, backend.ErrTransient)
	wantValues(t, first, refs, "old")
}

func TestResolverStatsCountRequestedReferences(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"a": "a", "b": "b"})
	r, clock := testResolver(t, reader, testOptions())
	refs := []backend.Reference{ref("app", "a"), ref("app", "a"), ref("app", "b")}
	wantValues(t, r, refs, "a", "a", "b")
	wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "a", "b")
	clock.advance(time.Minute)
	reader.fail(backend.ErrTransient)
	wantError(t, r, refs, backend.ErrTransient)
	wantError(t, r, []backend.Reference{ref("cold", "key")}, backend.ErrTransient)
	if got := r.Stats(); got != (Stats{Hit: 2, Miss: 7}) {
		t.Fatalf("Stats = %+v, want Hit=2 Miss=7", got)
	}
}

func TestResolveCanceledContextDoesNotReadOrServeFreshCache(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"key": "value"})
	r, _ := testResolver(t, reader, testOptions())
	refs := []backend.Reference{ref("app", "key")}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	values, err := r.Resolve(ctx, refs)
	if values != nil || !errors.Is(err, context.Canceled) || reader.count("secret", "app") != 0 {
		t.Fatalf("cold canceled Resolve = %v, %v; reads %d", values, err, reader.count("secret", "app"))
	}
	wantValues(t, r, refs, "value")
	values, err = r.Resolve(ctx, refs)
	if values != nil || !errors.Is(err, context.Canceled) || reader.count("secret", "app") != 1 {
		t.Fatalf("warm canceled Resolve = %v, %v; reads %d", values, err, reader.count("secret", "app"))
	}
}

type resolveResult struct {
	values []string
	err    error
}

func resolveAsync(ctx context.Context, r *Resolver, refs []backend.Reference) <-chan resolveResult {
	result := make(chan resolveResult, 1)
	go func() {
		values, err := r.Resolve(ctx, refs)
		result <- resolveResult{values, err}
	}()
	return result
}

func TestResolveConcurrentSamePathReusesCompletedRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers = 24
		var calls atomic.Int64
		started, release := make(chan struct{}), make(chan struct{})
		reader := readFunc(func(ctx context.Context, _, _ string) (map[string]any, error) {
			if calls.Add(1) == 1 {
				close(started)
			}
			select {
			case <-release:
				return map[string]any{"key": "value"}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		r, _ := testResolver(t, reader, testOptions())
		results := make([]<-chan resolveResult, workers)
		for i := range results {
			results[i] = resolveAsync(t.Context(), r, []backend.Reference{ref("app", "key")})
		}
		<-started
		synctest.Wait()
		close(release)
		for _, result := range results {
			got := <-result
			if got.err != nil || !slices.Equal(got.values, []string{"value"}) {
				t.Fatalf("concurrent Resolve = %v, %v", got.values, got.err)
			}
		}
		if calls.Load() != 1 || r.Stats() != (Stats{Hit: workers - 1, Miss: 1}) {
			t.Fatalf("reads %d, stats %+v; want one refresh and fresh waiters", calls.Load(), r.Stats())
		}
	})
}

func TestResolveWaitingCallerCanCancelIndependently(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int64
		reader := readFunc(func(context.Context, string, string) (map[string]any, error) {
			if calls.Add(1) == 1 {
				close(started)
			}
			<-release
			return map[string]any{"key": "value"}, nil
		})
		r, _ := testResolver(t, reader, testOptions())
		refs := []backend.Reference{ref("app", "key")}
		leader := resolveAsync(t.Context(), r, refs)
		<-started
		ctx, cancel := context.WithCancel(t.Context())
		waiter := resolveAsync(ctx, r, refs)
		synctest.Wait()
		cancel()
		canceled := <-waiter
		close(release)
		success := <-leader
		if canceled.values != nil || !errors.Is(canceled.err, context.Canceled) {
			t.Fatalf("waiter = %v, %v; want cancellation", canceled.values, canceled.err)
		}
		if success.err != nil || !slices.Equal(success.values, []string{"value"}) || calls.Load() != 1 {
			t.Fatalf("leader = %v, %v; reads %d", success.values, success.err, calls.Load())
		}
	})
}

func TestResolveLeaderCancellationDoesNotCancelWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		var calls atomic.Int64
		reader := readFunc(func(ctx context.Context, _, _ string) (map[string]any, error) {
			if calls.Add(1) == 1 {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return map[string]any{"key": "value"}, nil
		})
		r, _ := testResolver(t, reader, testOptions())
		refs := []backend.Reference{ref("app", "key")}
		ctx, cancel := context.WithCancel(t.Context())
		leader := resolveAsync(ctx, r, refs)
		<-started
		waiter := resolveAsync(t.Context(), r, refs)
		synctest.Wait()
		cancel()
		canceled, success := <-leader, <-waiter
		if canceled.values != nil || !errors.Is(canceled.err, context.Canceled) {
			t.Fatalf("leader = %v, %v; want cancellation", canceled.values, canceled.err)
		}
		if success.err != nil || !slices.Equal(success.values, []string{"value"}) || calls.Load() != 2 {
			t.Fatalf("waiter = %v, %v; reads %d", success.values, success.err, calls.Load())
		}
	})
}

func TestResolveCanceledReadDoesNotReturnExpiredValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		var calls atomic.Int64
		reader := readFunc(func(ctx context.Context, _, _ string) (map[string]any, error) {
			if calls.Add(1) == 1 {
				return map[string]any{"key": "old"}, nil
			}
			close(started)
			<-ctx.Done()
			return nil, backend.ErrTransient
		})
		r, clock := testResolver(t, reader, testOptions())
		refs := []backend.Reference{ref("app", "key")}
		wantValues(t, r, refs, "old")
		clock.advance(time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		result := resolveAsync(ctx, r, refs)
		<-started
		cancel()
		got := <-result
		if got.values != nil || !errors.Is(got.err, context.Canceled) {
			t.Fatalf("canceled refresh = %v, %v; want nil, cancellation", got.values, got.err)
		}
	})
}

func TestResolveConcurrentDenialAndOutageDoNotReturnExpiredValue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int64
		reader := readFunc(func(context.Context, string, string) (map[string]any, error) {
			switch calls.Add(1) {
			case 1:
				return map[string]any{"key": "old"}, nil
			case 2:
				close(started)
				<-release
				return nil, backend.ErrForbidden
			default:
				return nil, backend.ErrTransient
			}
		})
		r, clock := testResolver(t, reader, testOptions())
		refs := []backend.Reference{ref("app", "key")}
		wantValues(t, r, refs, "old")
		clock.advance(time.Minute)
		denied := resolveAsync(t.Context(), r, refs)
		<-started
		waiter := resolveAsync(t.Context(), r, refs)
		synctest.Wait()
		close(release)
		first, second := <-denied, <-waiter
		if first.values != nil || !errors.Is(first.err, backend.ErrForbidden) {
			t.Fatalf("denied request = %v, %v", first.values, first.err)
		}
		if second.values != nil || !errors.Is(second.err, backend.ErrTransient) {
			t.Fatalf("waiting request resurrected stale data: %v, %v", second.values, second.err)
		}
		wantError(t, r, refs, backend.ErrTransient)
	})
}

func TestResolveUnrelatedPathDoesNotWaitForNetworkIO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		reader := readFunc(func(_ context.Context, _, path string) (map[string]any, error) {
			if path == "blocked" {
				close(started)
				<-release
			}
			return map[string]any{"key": path}, nil
		})
		r, _ := testResolver(t, reader, testOptions())
		blocked := resolveAsync(t.Context(), r, []backend.Reference{ref("blocked", "key")})
		<-started
		wantValues(t, r, []backend.Reference{ref("independent", "key")}, "independent")
		close(release)
		result := <-blocked
		if result.err != nil || !slices.Equal(result.values, []string{"blocked"}) {
			t.Fatalf("blocked path = %v, %v", result.values, result.err)
		}
	})
}

func TestResolveConcurrentAccessAndEviction(t *testing.T) {
	t.Parallel()
	reader := readFunc(func(_ context.Context, mount, path string) (map[string]any, error) {
		return map[string]any{"a": mount + "/" + path + "/a", "b": mount + "/" + path + "/b"}, nil
	})
	options := testOptions()
	options.MaxEntries = 3
	r, _ := testResolver(t, reader, options)
	var workers sync.WaitGroup
	failures := make(chan error, 16)
	for worker := range 16 {
		workers.Go(func() {
			for iteration := range 20 {
				path := fmt.Sprintf("path-%d", (worker+iteration)%5)
				values, err := r.Resolve(t.Context(), []backend.Reference{ref(path, "a"), ref(path, "b")})
				if err != nil || !slices.Equal(values, []string{"secret/" + path + "/a", "secret/" + path + "/b"}) {
					failures <- fmt.Errorf("Resolve = %v, %v", values, err)
					return
				}
				_ = r.Stats()
			}
		})
	}
	workers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

func cacheMetrics(t *testing.T, observer *observe.Observer, want ...string) {
	t.Helper()
	response := httptest.NewRecorder()
	observer.ServeHTTP(response, httptest.NewRequest("GET", "/metrics", nil))
	for _, line := range want {
		if !strings.Contains(response.Body.String(), line+"\n") {
			t.Errorf("metrics missing %q", line)
		}
	}
}

func TestResolverObservesCacheOutcomesAndEntries(t *testing.T) {
	t.Parallel()
	reader := newMemoryReader()
	reader.put("secret", "app", map[string]any{"a": "a", "b": "b", "c": "c"})
	options := testOptions()
	options.MaxEntries = 2
	r, clock := testResolver(t, reader, options)
	observer := observe.New(nil)
	r.SetObserver(observer)
	wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "a", "b")
	wantValues(t, r, []backend.Reference{ref("app", "a")}, "a")
	wantValues(t, r, []backend.Reference{ref("app", "c")}, "c")
	cacheMetrics(t, observer,
		`openshell_hcv_cache_entries 2`,
		`openshell_hcv_cache_events_total{kind="hit"} 1`,
		`openshell_hcv_cache_events_total{kind="miss"} 3`,
		`openshell_hcv_cache_events_total{kind="eviction"} 1`,
	)
	clock.advance(time.Minute)
	reader.fail(backend.ErrTransient)
	wantError(t, r, []backend.Reference{ref("app", "a"), ref("app", "c")}, backend.ErrTransient)
	cacheMetrics(t, observer,
		`openshell_hcv_cache_events_total{kind="miss"} 5`,
		`openshell_hcv_cache_entries 0`,
	)
	reader.fail(backend.ErrForbidden)
	wantError(t, r, []backend.Reference{ref("app", "a")}, backend.ErrForbidden)
	cacheMetrics(t, observer,
		`openshell_hcv_cache_entries 0`,
		`openshell_hcv_cache_events_total{kind="eviction"} 1`,
	)
}

func TestResolverObservesInvalidatedFieldsAndDisabledCache(t *testing.T) {
	t.Parallel()
	t.Run("invalidated field", func(t *testing.T) {
		reader := newMemoryReader()
		reader.put("secret", "app", map[string]any{"a": "a", "b": "b"})
		r, _ := testResolver(t, reader, testOptions())
		observer := observe.New(nil)
		r.SetObserver(observer)
		wantValues(t, r, []backend.Reference{ref("app", "a"), ref("app", "b")}, "a", "b")
		reader.put("secret", "app", map[string]any{"b": "b", "c": "c"})
		wantValues(t, r, []backend.Reference{ref("app", "c")}, "c")
		cacheMetrics(t, observer, `openshell_hcv_cache_entries 2`, `openshell_hcv_cache_events_total{kind="eviction"} 0`)
	})
	t.Run("disabled cache", func(t *testing.T) {
		reader := newMemoryReader()
		reader.put("secret", "app", map[string]any{"a": "a"})
		r, _ := testResolver(t, reader, Options{})
		observer := observe.New(nil)
		r.SetObserver(observer)
		wantValues(t, r, []backend.Reference{ref("app", "a")}, "a")
		wantValues(t, r, []backend.Reference{ref("app", "a")}, "a")
		cacheMetrics(t, observer, `openshell_hcv_cache_entries 0`, `openshell_hcv_cache_events_total{kind="miss"} 2`)
	})
}

func TestResolverCacheLogsContainOnlyAggregates(t *testing.T) {
	t.Parallel()
	const private = "credential-body-role-token-private"
	var logs bytes.Buffer
	observer := observe.New(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	reader := newMemoryReader()
	reader.put("private-mount", "private-path", map[string]any{"private-key": private})
	r, clock := testResolver(t, reader, testOptions())
	r.SetObserver(observer)
	refs := []backend.Reference{{Mount: "private-mount", Path: "private-path", Key: "private-key"}}
	wantValues(t, r, refs, private)
	clock.advance(time.Minute)
	reader.fail(fmt.Errorf("%s: %w", private, backend.ErrTransient))
	wantError(t, r, refs, backend.ErrTransient)
	for _, sensitive := range []string{private, "private-mount", "private-path", "private-key", "tenant/team"} {
		if strings.Contains(logs.String(), sensitive) {
			t.Errorf("cache logs contain %q", sensitive)
		}
	}
	if !strings.Contains(logs.String(), `"msg":"credential cache"`) || !strings.Contains(logs.String(), `"miss":2`) {
		t.Fatal("cache aggregate logs are missing")
	}
}

func TestForgetDiscardsPendingCacheSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		calls := 0
		r, _ := testResolver(t, readFunc(func(context.Context, string, string) (map[string]any, error) {
			calls++
			if calls == 1 {
				close(started)
				<-release
				return map[string]any{"key": "before"}, nil
			}
			return map[string]any{"key": "after"}, nil
		}), testOptions())
		reference := ref("app", "key")
		refs := []backend.Reference{reference}
		pending := resolveAsync(t.Context(), r, refs)
		<-started
		r.Forget(reference)
		close(release)
		if result := <-pending; result.err != nil {
			t.Fatal(result.err)
		}
		wantValues(t, r, refs, "after")
	})
}

func TestFreshContextBypassesTTLAndDenyEvicts(t *testing.T) {
	var calls int
	denied := false
	value := "A"
	r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
		calls++
		if denied {
			return nil, backend.ErrForbidden
		}
		return map[string]any{"key": value}, nil
	}), "scope", Options{TTL: time.Hour, MaxEntries: 8})
	if err != nil {
		t.Fatal(err)
	}
	refs := []backend.Reference{{Mount: "secret", Path: "team/a", Key: "key"}}
	resolve := func(ctx context.Context, want string) {
		t.Helper()
		out, err := r.Resolve(ctx, refs)
		if err != nil || len(out) != 1 || out[0] != want {
			t.Fatalf("unexpected resolve result; err=%v", err)
		}
	}
	resolve(t.Context(), "A")
	value = "B"
	resolve(t.Context(), "A")
	if calls != 1 {
		t.Fatal("TTL did not cache")
	}
	resolve(FreshContext(t.Context()), "B")
	if calls != 2 {
		t.Fatal("fresh read reused cache")
	}
	denied = true
	if _, err := r.Resolve(FreshContext(t.Context()), refs); !errors.Is(err, backend.ErrForbidden) {
		t.Fatal("deny not propagated")
	}
	if _, err := r.Resolve(t.Context(), refs); !errors.Is(err, backend.ErrForbidden) {
		t.Fatal("denied value remained cached")
	}
}

func TestFreshReadCannotRepopulateAfterConcurrentInvalidation(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	calls := 0
	r, err := New(readFunc(func(context.Context, string, string) (map[string]any, error) {
		calls++
		if calls == 1 {
			close(started)
			<-release
			return map[string]any{"key": "A"}, nil
		}
		return map[string]any{"key": "B"}, nil
	}), "workspace", Options{TTL: time.Hour, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	ref := backend.Reference{Mount: "secret", Path: "team/a", Key: "key"}
	done := make(chan error, 1)
	go func() { _, err := r.Resolve(FreshContext(t.Context()), []backend.Reference{ref}); done <- err }()
	<-started
	r.Forget(ref)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	out, err := r.Resolve(t.Context(), []backend.Reference{ref})
	if err != nil || out[0] != "B" || calls != 2 {
		t.Fatal("invalidated fresh read repopulated cache")
	}
}
