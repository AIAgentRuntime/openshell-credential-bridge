// Package identity owns everything about authenticating to Vault as a
// persona and reading as that persona: session creation and deduplication,
// per-identity Vault target (address, namespace, CA), bounded live sessions,
// and revocation with cache eviction. Broker runtime factories select explicit workspace identities; callers cannot
// override those identities through credential requests.
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/vault"
)

// MaxIdentities caps live sessions so one misbehaving tenant set cannot
// exhaust file descriptors or Vault tokens. Parity with config maxWorkspaceRoles.
const MaxIdentities = 256

var (
	ErrLimit     = errors.New("identity limit reached")
	ErrNotFound  = errors.New("identity not found")
	ErrSpec      = errors.New("invalid identity spec")
	ErrRevoked   = errors.New("identity revoked")
	ErrDifferent = errors.New("identity already exists with a different spec")
)

// Spec declaratively describes one Vault identity. Namespace, address and CA
// are per identity, not process-wide: two tenants in different Vault
// Enterprise namespaces or clusters are simply two Specs.
type Spec struct {
	TokenNamespace, ServiceAccount string // TokenRequest target, never a signed token
	ID                             string // stable workspace identity, e.g. "workspace:tenant-a"
	Address                        string
	Namespace                      string // Vault Enterprise namespace; empty = default
	CAFile                         string // empty = system roots
	Mount                          string // Kubernetes auth mount
	Role                           string
	JWT                            string // low-level factory input; the Bridge rejects supplied JWTs and uses TokenRequest
	Timeout                        time.Duration
	Retry                          config.Retry
}

// Factory builds the underlying Vault client for a Spec. Injected for tests.
type Factory func(Spec) (*vault.Client, error)

// Identity is one live persona: a deduplicated Vault session plus an optional
// TTL read cache. Sessions are shared across Specs that name the same target.
type Identity struct {
	spec     Spec
	client   *vault.Client
	resolver *cache.Resolver
	stop     context.CancelFunc

	mu      sync.Mutex
	refs    int
	revoked bool
}

func (i *Identity) ID() string { return i.spec.ID }

func (i *Identity) Spec() Spec { return i.spec }

// Read returns the KV v2 data map under this identity, without cache. The
// Broker workspace resolver uses it for role-scoped fresh reads.
func (i *Identity) Read(ctx context.Context, mount, path string) (map[string]any, error) {
	i.mu.Lock()
	revoked := i.revoked
	i.mu.Unlock()
	if revoked {
		return nil, ErrRevoked
	}
	return i.client.Read(ctx, mount, path)
}

// WriteField patches one explicitly authorized KV v2 field under this identity.
// Authorization and output-path policy are enforced by the caller before this
// method is reached.
func (i *Identity) WriteField(ctx context.Context, mount, path, key, value string) error {
	i.mu.Lock()
	revoked := i.revoked
	i.mu.Unlock()
	if revoked {
		return ErrRevoked
	}
	return i.client.WriteField(ctx, mount, path, key, value)
}

// Resolver exposes the identity's cached read path to the Credential Driver.
// Runtime Broker routing uses only explicitly configured workspace identities.
func (i *Identity) Resolver() *cache.Resolver { return i.resolver }

// Resolve and Forget forward to the identity's own cache so *Identity itself
// satisfies the scoped resolver interface.
func (i *Identity) Resolve(ctx context.Context, refs []backend.Reference) ([]string, error) {
	return i.resolver.Resolve(ctx, refs)
}

func (i *Identity) Forget(ref backend.Reference) { i.resolver.Forget(ref) }

// Stats reports the identity's cache counters.
func (i *Identity) Stats() cache.Stats { return i.resolver.Stats() }

// Check verifies Vault authentication now; used for fail-fast startup.
func (i *Identity) Check(ctx context.Context) error { return i.client.Check(ctx) }

func (i *Identity) retain() {
	i.mu.Lock()
	i.refs++
	i.mu.Unlock()
}

type Manager struct {
	factory   Factory
	cacheOpts cache.Options
	observer  *observe.Observer

	mu   sync.Mutex
	live map[string]*Identity // dedup key -> identity
	byID map[string][]string  // spec ID -> dedup keys
	max  int
}

// NewManager builds a Manager. Call SetObserver before the first Ensure.
func NewManager(factory Factory, cacheOpts cache.Options) *Manager {
	return &Manager{factory: factory, cacheOpts: cacheOpts, live: map[string]*Identity{}, byID: map[string][]string{}, max: MaxIdentities}
}

func (m *Manager) SetObserver(o *observe.Observer) {
	m.mu.Lock()
	m.observer = o
	m.mu.Unlock()
}

func digest(s Spec) string {
	h := sha256.New()
	for _, part := range []string{s.ID, s.Address, s.Namespace, s.CAFile, s.Mount, s.Role, s.JWT, s.TokenNamespace, s.ServiceAccount} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Ensure returns the live identity for a Spec, creating and starting it when
// no identical session exists yet. Identical Specs (same target and auth)
// share one session; a different Spec reusing a live ID is rejected.
func (m *Manager) Ensure(ctx context.Context, spec Spec) (*Identity, error) {
	if spec.ID == "" || spec.Address == "" || spec.Role == "" {
		return nil, fmt.Errorf("%w: id, address and role are required", ErrSpec)
	}
	key := digest(spec)
	m.mu.Lock()
	id, ok, different := m.findLocked(spec.ID, key)
	m.mu.Unlock()
	if ok {
		return id, nil
	} else if different {
		return nil, fmt.Errorf("%w: %s", ErrDifferent, spec.ID)
	}
	client, err := m.factory(spec) // outside the lock: may contact Vault
	if err != nil {
		return nil, err
	}
	resolver, err := cache.New(client, spec.Namespace, m.cacheOpts)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok, _ := m.findLocked(spec.ID, key); ok { // lost a race with a twin Ensure
		return id, nil
	}
	if len(m.live) >= m.max {
		return nil, ErrLimit
	}
	if m.observer != nil {
		client.SetObserver(m.observer)
		resolver.SetObserver(m.observer)
	}
	runCtx, stop := context.WithCancel(context.Background())
	fresh := &Identity{spec: spec, client: client, resolver: resolver, stop: stop}
	m.live[key] = fresh
	m.byID[spec.ID] = append(m.byID[spec.ID], key)
	fresh.retain()
	go client.Run(runCtx)
	return fresh, nil
}

// findLocked returns the live identity when ID already names this exact
// Spec (retaining it), or the different-spec sentinel. Callers hold m.mu.
func (m *Manager) findLocked(id, key string) (*Identity, bool, bool) {
	keys, exists := m.byID[id]
	if !exists {
		return nil, false, false
	}
	for _, k := range keys {
		if k == key {
			if e, ok := m.live[k]; ok {
				e.retain()
				return e, true, false
			}
		}
	}
	return nil, false, true
}

// Revoke drops one reference to the identity behind id. When the last
// reference goes, the session stops and its cached values are discarded.
func (m *Manager) Revoke(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := m.byID[id]
	if len(keys) == 0 {
		return ErrNotFound
	}
	last := false
	for _, k := range keys {
		if e, ok := m.live[k]; ok {
			e.mu.Lock()
			e.refs--
			if e.refs <= 0 {
				e.revoked = true
				last = true
			}
			e.mu.Unlock()
		}
	}
	if last {
		for _, k := range keys {
			if e, ok := m.live[k]; ok {
				e.stop()
				e.resolver.Close()
				delete(m.live, k)
			}
		}
		delete(m.byID, id)
	}
	return nil
}

// Get returns the identity registered under id, if any.
func (m *Manager) Get(id string) (*Identity, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.byID[id] {
		if e, ok := m.live[k]; ok {
			return e, true
		}
	}
	return nil, false
}

// List returns the live Specs, one per deduplicated session.
func (m *Manager) List() []Spec {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Spec, 0, len(m.live))
	for _, e := range m.live {
		out = append(out, e.spec)
	}
	return out
}

// Stats sums cache counters across live sessions.
func (m *Manager) Stats() cache.Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	var s cache.Stats
	for _, e := range m.live {
		cs := e.Stats()
		s.Hit += cs.Hit
		s.Miss += cs.Miss
	}
	return s
}
