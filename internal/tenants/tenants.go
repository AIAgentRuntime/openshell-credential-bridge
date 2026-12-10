// Package tenants manages multi-tenant secret mappings: per-namespace Vault
// identities (same SA name, different roles), key mappings with rotation,
// config persisted in the credential store and values kept only in memory.
package tenants

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

// Type is the object type used to persist the mapping config in the
// credential store (sqlite/postgres/memory alike).
const Type = "bridge.tenant-mapping"

const configID = "all" // one row holds the whole JSON array

type Entry struct {
	Key      string `json:"key"`
	Path     string `json:"path"`     // full KV v2 path: /v1/<mount>/data/<logical>
	Rotation string `json:"rotation"` // Go duration, e.g. "60s"

	rot     time.Duration
	mount   string
	logical string
}

type Tenant struct {
	Namespace string  `json:"namespace"`
	SA        string  `json:"sa"`
	Token     string  `json:"token,omitempty"` // service-account JWT; empty = bridge's own
	Role      string  `json:"role"`            // Vault role; empty = Namespace
	Mapping   []Entry `json:"mapping"`
}

// Redacted is the externally visible shape: never returns tokens.
type Redacted struct {
	Namespace string  `json:"namespace"`
	SA        string  `json:"sa"`
	Role      string  `json:"role"`
	Mapping   []Entry `json:"mapping"`
}

var (
	ErrInvalid   = errors.New("invalid tenant mapping")
	ErrEmptyName = errors.New("tenant namespace is required")
)

func (e *Entry) parse() error {
	d, err := time.ParseDuration(e.Rotation)
	if err != nil || d <= 0 {
		return fmt.Errorf("%w: rotation %q is not a positive duration", ErrInvalid, e.Rotation)
	}
	e.rot = d
	mount, logical, ok := splitKVPath(e.Path)
	if !ok {
		return fmt.Errorf("%w: path %q must look like /v1/<mount>/data/<logical>", ErrInvalid, e.Path)
	}
	if strings.TrimSpace(e.Key) == "" {
		return fmt.Errorf("%w: key is required", ErrInvalid)
	}
	e.mount, e.logical = mount, logical
	return nil
}

// splitKVPath turns "/v1/global/kv/data/a/b" into ("global/kv", "a/b").
func splitKVPath(p string) (mount, logical string, ok bool) {
	rest, found := strings.CutPrefix(p, "/v1/")
	if !found {
		return "", "", false
	}
	i := strings.Index(rest, "/data/")
	if i <= 0 || i+6 >= len(rest) {
		return "", "", false
	}
	return rest[:i], rest[i+6:], true
}

func validate(t *Tenant) error {
	if strings.TrimSpace(t.Namespace) == "" {
		return ErrEmptyName
	}
	if strings.TrimSpace(t.SA) == "" {
		return fmt.Errorf("%w: sa is required", ErrInvalid)
	}
	if t.Role == "" {
		t.Role = t.Namespace
	}
	if len(t.Mapping) == 0 {
		return fmt.Errorf("%w: mapping is empty", ErrInvalid)
	}
	seen := map[string]bool{}
	for i := range t.Mapping {
		if err := t.Mapping[i].parse(); err != nil {
			return fmt.Errorf("mapping %d: %w", i, err)
		}
		if seen[t.Mapping[i].Key] {
			return fmt.Errorf("%w: duplicate key %q", ErrInvalid, t.Mapping[i].Key)
		}
		seen[t.Mapping[i].Key] = true
	}
	return nil
}

// ReaderFor builds a backend.Reader that authenticates as the tenant.
type ReaderFor func(Tenant) (backend.Reader, error)

type Manager struct {
	store     storage.ObjectStore
	readerFor ReaderFor

	mu      sync.RWMutex
	tenants map[string]Tenant
	values  map[string]map[string]any
	stop    context.CancelFunc
}

func New(store storage.ObjectStore, readerFor ReaderFor) *Manager {
	return &Manager{store: store, readerFor: readerFor, tenants: map[string]Tenant{}, values: map[string]map[string]any{}}
}

// Start loads persisted config (if any) and keeps values fresh in memory.
func (m *Manager) Start(ctx context.Context) error {
	obj, err := m.store.Get(ctx, storage.Key{ObjectType: Type, ID: configID})
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	var list []Tenant
	if err := json.Unmarshal(obj.Payload, &list); err != nil {
		return fmt.Errorf("persisted tenant config is corrupt: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range list {
		// Parsed fields (rotation duration, mount split) do not survive JSON;
		// re-validate so a bad row cannot panic the refresh loop.
		if err := validate(&t); err != nil {
			continue
		}
		m.tenants[t.Namespace] = t
	}
	m.restartRefreshLocked(ctx)
	return nil
}

// Replace validates, persists and activates a full tenant set.
func (m *Manager) Replace(ctx context.Context, list []Tenant) error {
	for i := range list {
		if err := validate(&list[i]); err != nil {
			return fmt.Errorf("tenant %d (%s): %w", i, list[i].Namespace, err)
		}
	}
	byName := map[string]Tenant{}
	for _, t := range list {
		if _, dup := byName[t.Namespace]; dup {
			return fmt.Errorf("%w: duplicate namespace %q", ErrInvalid, t.Namespace)
		}
		byName[t.Namespace] = t
	}
	payload, err := json.Marshal(list)
	if err != nil {
		return err
	}
	key := storage.Key{ObjectType: Type, ID: configID}
	condition := storage.Condition{MustCreate: true}
	if _, err := m.store.Get(ctx, key); err == nil {
		// Replace at the observed version; a concurrent writer conflicts.
		obj, _ := m.store.Get(ctx, key)
		rv := obj.ResourceVersion
		condition = storage.Condition{ExpectedResourceVersion: &rv}
	}
	if err := m.store.Put(ctx, storage.Write{
		Object: storage.Object{Key: key, Payload: payload},
		Condition: condition,
	}); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tenants = byName
	// Drop values of removed tenants so stale secrets do not linger in memory.
	for ns := range m.values {
		if _, ok := byName[ns]; !ok {
			delete(m.values, ns)
		}
	}
	m.restartRefreshLocked(ctx)
	return nil
}

// restartRefreshLocked stops every refresher and starts fresh ones.
// Callers must hold m.mu.
func (m *Manager) restartRefreshLocked(ctx context.Context) {
	if m.stop != nil {
		m.stop()
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	m.stop = cancel
	for _, t := range m.tenants {
		reader, err := m.readerFor(t)
		if err != nil {
			// A broken identity must not kill the whole manager; values stay
			// empty and the next Replace or process start retries.
			continue
		}
		for _, e := range t.Mapping {
			m.spawnRefresh(runCtx, t, reader, e)
		}
	}
}

func (m *Manager) spawnRefresh(ctx context.Context, t Tenant, reader backend.Reader, e Entry) {
	go func() {
		m.refreshOnce(ctx, t, reader, e)
		tk := time.NewTicker(e.rot)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				m.refreshOnce(ctx, t, reader, e)
			}
		}
	}()
}

func (m *Manager) refreshOnce(ctx context.Context, t Tenant, reader backend.Reader, e Entry) {
	data, err := reader.Read(ctx, e.mount, e.logical)
	if err != nil {
		return // keep last good value; the ticker retries
	}
	v, ok := data[e.Key]
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.values[t.Namespace] == nil {
		m.values[t.Namespace] = map[string]any{}
	}
	m.values[t.Namespace][e.Key] = v
}

// Redacted lists the configured tenants without tokens.
func (m *Manager) Redacted() []Redacted {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Redacted, 0, len(m.tenants))
	for _, t := range m.tenants {
		out = append(out, Redacted{Namespace: t.Namespace, SA: t.SA, Role: t.Role, Mapping: t.Mapping})
	}
	return out
}

// WorkspacePrefixes reports the logical-path prefixes a workspace may
// reference, derived from its onboarded mappings: the first path segment of
// every mapping's logical path (e.g. t-itamid-os-1/secret/svc.admin.x yields
// "t-itamid-os-1/"). The second result is false when the workspace has no
// onboarded mappings, leaving it governed only by the global allowlist.
func (m *Manager) WorkspacePrefixes(workspace string) ([]backend.Prefix, bool) {
	m.mu.RLock()
	t, ok := m.tenants[workspace]
	m.mu.RUnlock()
	if !ok {
		return nil, false
	}
	seen := map[backend.Prefix]bool{}
	var out []backend.Prefix
	for _, e := range t.Mapping {
		p := backend.Prefix{Mount: e.mount}
		if i := strings.IndexByte(e.logical, '/'); i > 0 {
			p.Prefix = e.logical[:i+1] // tenant directory, e.g. "t-itamid-os-1/"
		} else {
			p.Prefix = e.logical // exact file path
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, true
}

// Values snapshots the in-memory secret values.
func (m *Manager) Values() map[string]map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]map[string]any, len(m.values))
	for ns, kv := range m.values {
		cp := make(map[string]any, len(kv))
		for k, v := range kv {
			cp[k] = v
		}
		out[ns] = cp
	}
	return out
}