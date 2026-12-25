// Package cache resolves requested Vault fields with an optional TTL memory cache.
package cache

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/rpcstate"
)

// Options controls secret caching independently of the Vault client's token cache.
type Options struct {
	TTL        time.Duration
	MaxEntries int // Zero has no entry-count limit; positive values enable LRU eviction.
	FileBudget *ByteBudget
}

// Stats contains cumulative per-reference counters, including duplicate
// references. Hit counts fresh cache service; Miss counts keys in actual Vault
// read attempts (including TTL=0).
// Completed path operations count even when another path fails the batch.
type Stats struct {
	Hit  uint64
	Miss uint64
}

type pathID struct {
	namespace string
	mount     string
	path      string
}

type pathRequest struct {
	path    pathID
	indices []int
}

const (
	maxFileValueBytes   int64 = 1 << 20
	maxFileResolveBytes int64 = 16 << 20
)

type cacheEntry struct {
	path      pathID
	key       string
	value     string
	fetchedAt time.Time
	expiry    *list.Element // Position in fetch order, independent of LRU hits.
}

// A gate serializes refreshes, not their results: a waiter rechecks the cache
// and uses its own context for any subsequent read. Gates exist only while used.
type pathGate struct {
	held       chan struct{}
	users      int
	generation uint64 // Incremented by Forget under mu.
}

// Resolver caches only requested fields. Its namespace and reader identity are
// fixed for its lifetime. Resolve is safe for concurrent use.
type Resolver struct {
	reader    backend.Reader
	namespace string
	options   Options
	now       func() time.Time
	observer  *observe.Observer

	mu              sync.Mutex
	paths           map[pathID]map[string]*list.Element
	lru             list.List
	gates           map[pathID]*pathGate
	expires         list.List // LRU elements ordered by successful fetch time.
	timer           *time.Timer
	timerGeneration uint64
	closed          bool
	hit             atomic.Uint64
	miss            atomic.Uint64
}

// Stats returns thread-safe cumulative counters without credential identifiers.
func (r *Resolver) Stats() Stats {
	return Stats{Hit: r.hit.Load(), Miss: r.miss.Load()}
}

// SetObserver installs operational signals before the resolver is first used.
func (r *Resolver) SetObserver(observer *observe.Observer) {
	r.observer = observer
	observer.Entries(r.lru.Len())
}

// New creates an empty resolver. A zero TTL disables caching.
func New(reader backend.Reader, namespace string, options Options) (*Resolver, error) {
	if reader == nil {
		return nil, errors.New("cache reader is required")
	}
	if options.TTL < 0 {
		return nil, errors.New("cache ttl must not be negative")
	}
	if options.TTL > 0 {
		if options.MaxEntries < 0 {
			return nil, errors.New("cache max entries must not be negative")
		}
	}
	r := &Resolver{
		reader:    reader,
		namespace: strings.Trim(namespace, "/"),
		options:   options,
		now:       time.Now,
	}
	if options.TTL > 0 {
		r.paths = make(map[pathID]map[string]*list.Element)
		r.gates = make(map[pathID]*pathGate)
	}
	return r, nil
}

type freshReadKey struct{}

// FreshContext bypasses request TTL, including after waiting for another read.
func FreshContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshReadKey{}, true)
}

// Resolve returns values in reference order, reading each required path at most
// once per call. Any error fails the entire batch and returns no values.
func (r *Resolver) Resolve(ctx context.Context, refs []backend.Reference) ([]string, error) {
	if logger := r.observer.Log(); logger.Enabled(ctx, slog.LevelDebug) {
		defer func() {
			stats := r.Stats()
			r.mu.Lock()
			entries := r.lru.Len()
			r.mu.Unlock()
			logger.DebugContext(ctx, "credential cache", "hit", stats.Hit, "miss", stats.Miss, "entries", entries)
		}()
	}
	if len(refs) == 0 {
		return []string{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	groups := make([]pathRequest, 0)
	groupIndex := make(map[pathID]int)
	for i, ref := range refs {
		path := pathID{namespace: r.namespace, mount: ref.Mount, path: ref.Path}
		index, ok := groupIndex[path]
		if !ok {
			index = len(groups)
			groupIndex[path] = index
			groups = append(groups, pathRequest{path: path})
		}
		groups[index].indices = append(groups[index].indices, i)
	}
	values := make([]string, len(refs))
	var reservation *ByteReservation
	if _, fileReader := r.reader.(backend.FieldReader); fileReader && r.options.FileBudget != nil {
		estimate := int64(0)
		if sizer, ok := r.reader.(backend.FieldSizer); ok {
			for _, ref := range refs {
				size, err := sizer.FieldSize(ctx, ref)
				if err != nil {
					return nil, err
				}
				if size < 0 || size > maxFileValueBytes {
					return nil, backend.ErrInvalidData
				}
				if estimate > maxFileResolveBytes-size {
					return nil, backend.ErrResourceExhausted
				}
				estimate += size
			}
		} else {
			estimate = int64(len(refs)) * maxFileValueBytes
		}
		var err error
		reservation, err = r.options.FileBudget.Acquire(ctx, estimate)
		if err != nil {
			return nil, err
		}
		if !rpcstate.RegisterRelease(ctx, reservation.Release) {
			defer reservation.Release()
		}
	}
	var fileResolveBytes int64
	for _, group := range groups {
		if err := r.resolvePath(ctx, group, refs, values, reservation, &fileResolveBytes); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func (r *Resolver) resolvePath(ctx context.Context, group pathRequest, refs []backend.Reference, values []string, reservation *ByteReservation, fileResolveBytes *int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var gate *pathGate
	var generation uint64
	if r.options.TTL > 0 {
		if ctx.Value(freshReadKey{}) != true && r.cachedValues(group, refs, values) {
			r.hit.Add(uint64(len(group.indices)))
			r.observer.Cache("hit", uint64(len(group.indices)))
			return nil
		}
		var err error
		gate, err = r.acquirePath(ctx, group.path)
		if err != nil {
			return err
		}
		defer r.releasePath(group.path, gate, true)
		// Another caller may have populated every requested field while we waited.
		if ctx.Value(freshReadKey{}) != true && r.cachedValues(group, refs, values) {
			r.hit.Add(uint64(len(group.indices)))
			r.observer.Cache("hit", uint64(len(group.indices)))
			return nil
		}
		r.mu.Lock()
		generation = gate.generation
		r.mu.Unlock()
	}

	r.miss.Add(uint64(len(group.indices)))
	r.observer.Cache("miss", uint64(len(group.indices)))
	var data map[string]any
	var err error
	if fields, ok := r.reader.(backend.FieldReader); ok {
		data = make(map[string]any, len(group.indices))
		var pathReadBytes int64
		for _, i := range group.indices {
			if _, exists := data[refs[i].Key]; exists {
				continue
			}
			var value string
			value, err = fields.ReadField(ctx, refs[i])
			if err != nil {
				break
			}
			if int64(len(value)) > maxFileValueBytes {
				return backend.ErrInvalidData
			}
			occurrences := 0
			for _, index := range group.indices {
				if refs[index].Key == refs[i].Key {
					occurrences++
				}
			}
			valueBytes := int64(len(value)) * int64(occurrences)
			if pathReadBytes > maxFileResolveBytes-valueBytes {
				return backend.ErrResourceExhausted
			}
			pathReadBytes += valueBytes
			if reservation != nil {
				if *fileResolveBytes > maxFileResolveBytes-valueBytes {
					return backend.ErrResourceExhausted
				}
				if err := reservation.Ensure(ctx, *fileResolveBytes+valueBytes); err != nil {
					return err
				}
				*fileResolveBytes += valueBytes
			}
			data[refs[i].Key] = value
		}
	} else {
		data, err = r.reader.Read(ctx, group.path.mount, group.path.path)
	}
	if err != nil {
		err = readError(err)
		if r.options.TTL > 0 && !errors.Is(err, backend.ErrTransient) {
			r.mu.Lock()
			for _, element := range r.paths[group.path] {
				r.remove(element)
			}
			r.mu.Unlock()
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}

	var valueErr error
	for _, i := range group.indices {
		raw, exists := data[refs[i].Key]
		if !exists {
			valueErr = errors.Join(backend.ErrNotFound, backend.ErrFieldMissing)
			break
		}
		value, ok := raw.(string)
		if !ok || value == "" {
			valueErr = backend.ErrInvalidData
			break
		}
		values[i] = value
	}
	ctxErr := ctx.Err()
	if r.options.TTL > 0 {
		r.mu.Lock()
		// Even an unrequested previously cached field must not survive a
		// snapshot that proves it was deleted or is no longer a valid string.
		for key, element := range r.paths[group.path] {
			value, ok := data[key].(string)
			if !ok || value == "" {
				r.remove(element)
			}
		}
		if valueErr == nil && ctxErr == nil && !r.closed && gate.generation == generation {
			fetchedAt := r.now()
			for _, i := range group.indices {
				r.store(group.path, refs[i].Key, values[i], fetchedAt)
			}
		}
		r.mu.Unlock()
	}
	if ctxErr != nil {
		return ctxErr
	}
	return valueErr
}

// cachedValues serves only unexpired entries and does not extend their life.
func (r *Resolver) cachedValues(group pathRequest, refs []backend.Reference, values []string) bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	entries := r.paths[group.path]
	allFresh := true
	for _, i := range group.indices {
		element := entries[refs[i].Key]
		if element == nil {
			allFresh = false
			continue
		}
		entry := element.Value.(*cacheEntry)
		if now.Sub(entry.fetchedAt) >= r.options.TTL {
			r.remove(element)
			allFresh = false
			continue
		}
		values[i] = entry.value
	}
	if !allFresh {
		return false
	}
	for _, i := range group.indices {
		element := entries[refs[i].Key]
		r.lru.MoveToFront(element)
	}
	return true
}

// store and remove require mu to be held.
func (r *Resolver) store(path pathID, key, value string, fetchedAt time.Time) {
	entries := r.paths[path]
	if element := entries[key]; element != nil {
		entry := element.Value.(*cacheEntry)
		entry.value, entry.fetchedAt = value, fetchedAt
		r.lru.MoveToFront(element)
		r.expires.MoveToBack(entry.expiry)
		r.scheduleExpiry()
		return
	}
	if entries == nil {
		entries = make(map[string]*list.Element)
		r.paths[path] = entries
	}
	entry := &cacheEntry{path: path, key: key, value: value, fetchedAt: fetchedAt}
	element := r.lru.PushFront(entry)
	entries[key] = element
	entry.expiry = r.expires.PushBack(element)
	if r.options.MaxEntries > 0 && r.lru.Len() > r.options.MaxEntries {
		r.remove(r.lru.Back())
		r.observer.Cache("eviction", 1)
	}
	r.scheduleExpiry()
	r.observer.Entries(r.lru.Len())
}

func (r *Resolver) remove(element *list.Element) {
	entry := element.Value.(*cacheEntry)
	entries := r.paths[entry.path]
	delete(entries, entry.key)
	if len(entries) == 0 {
		delete(r.paths, entry.path)
	}
	r.lru.Remove(element)
	r.expires.Remove(entry.expiry)
	if r.expires.Len() == 0 {
		if r.timer != nil {
			r.timer.Stop()
			r.timer = nil
			r.timerGeneration++
		}
		r.paths = make(map[pathID]map[string]*list.Element)
	}
	r.observer.Entries(r.lru.Len())
}

// scheduleExpiry requires mu. A single demand-driven timer reaps the expired
// prefix even without requests. Hits never reorder expiry; fixed TTL and fetch
// times taken under mu keep this queue ordered without scanning live entries.
func (r *Resolver) scheduleExpiry() {
	if r.closed || r.timer != nil || r.expires.Len() == 0 {
		return
	}
	first := r.expires.Front().Value.(*list.Element).Value.(*cacheEntry)
	r.timerGeneration++
	generation := r.timerGeneration
	r.timer = time.AfterFunc(first.fetchedAt.Add(r.options.TTL).Sub(r.now()), func() { r.expire(generation) })
}

func (r *Resolver) expire(generation uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if generation != r.timerGeneration {
		return // A stopped callback must not displace a newer timer.
	}
	r.timer = nil
	now := r.now()
	for r.expires.Len() > 0 {
		element := r.expires.Front().Value.(*list.Element)
		if now.Sub(element.Value.(*cacheEntry).fetchedAt) < r.options.TTL {
			break
		}
		r.remove(element)
	}
	r.scheduleExpiry()
}

// Close releases cached values and stops idle expiry work. Reads already in
// flight cannot repopulate this retired cache. It does not close the reader.
func (r *Resolver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for r.lru.Len() > 0 {
		r.remove(r.lru.Back())
	}
}

// Forget evicts a reference after its registration is changed or deleted.
// A read already in progress may complete for its caller but cannot repopulate
// the cache with a snapshot taken before this invalidation.
func (r *Resolver) Forget(ref backend.Reference) {
	path := pathID{namespace: r.namespace, mount: ref.Mount, path: ref.Path}
	r.mu.Lock()
	defer r.mu.Unlock()
	if gate := r.gates[path]; gate != nil {
		gate.generation++
	}
	if element := r.paths[path][ref.Key]; element != nil {
		r.remove(element)
	}
}

func (r *Resolver) acquirePath(ctx context.Context, path pathID) (*pathGate, error) {
	r.mu.Lock()
	gate := r.gates[path]
	if gate == nil {
		gate = &pathGate{held: make(chan struct{}, 1)}
		r.gates[path] = gate
	}
	gate.users++
	r.mu.Unlock()
	select {
	case gate.held <- struct{}{}:
		if err := ctx.Err(); err != nil {
			r.releasePath(path, gate, true)
			return nil, err
		}
		return gate, nil
	case <-ctx.Done():
		r.releasePath(path, gate, false)
		return nil, ctx.Err()
	}
}

func (r *Resolver) releasePath(path pathID, gate *pathGate, held bool) {
	if held {
		<-gate.held
	}
	r.mu.Lock()
	gate.users--
	if gate.users == 0 {
		delete(r.gates, path)
	}
	r.mu.Unlock()
}

// Preserve only the public error category, never an SDK body or wrapped secret.
// Explicit failures take precedence over any joined transient classification.
func readError(err error) error {
	for _, category := range []error{
		backend.ErrForbidden,
		backend.ErrNotFound,
		backend.ErrUnauthenticated,
		backend.ErrTLS,
		backend.ErrInvalidData,
		backend.ErrResourceExhausted,
		backend.ErrUnavailable,
		context.Canceled,
		context.DeadlineExceeded,
		backend.ErrTransient,
	} {
		if errors.Is(err, category) {
			return backend.WithReadStatus(category, backend.ReadStatus(err))
		}
	}
	return backend.ErrUnavailable
}
