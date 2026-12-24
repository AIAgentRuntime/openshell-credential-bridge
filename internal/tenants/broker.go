// Package tenants owns explicitly configured workspace Broker identities.
// It never restores old mapping rows or accepts caller-supplied roles or JWTs.
package tenants

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
)

type Identity interface {
	ID() string
	Read(context.Context, string, string) (map[string]any, error)
}
type Ensurer interface {
	Ensure(context.Context, identity.Spec) (Identity, error)
	Revoke(string) error
}
type registration struct {
	id       Identity
	resolver *cache.Resolver
}
type Manager struct {
	mu            sync.RWMutex
	ids           Ensurer
	base          identity.Spec
	config        config.Broker
	registrations map[string]*registration
}

func New(ids Ensurer, base identity.Spec, cfg config.Broker) *Manager {
	bindings := make(map[string]config.Binding, len(cfg.Bindings))
	for ws, b := range cfg.Bindings {
		bindings[ws] = b
	}
	cfg.Bindings = bindings
	return &Manager{ids: ids, base: base, config: cfg, registrations: map[string]*registration{}}
}
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.config.Validate(); err != nil {
		return err
	}
	if !m.config.Enabled || len(m.config.Bindings) == 0 {
		return errors.New("workspace Broker required")
	}
	next := map[string]*registration{}
	discard := func() {
		for _, r := range next {
			r.resolver.Close()
			_ = m.ids.Revoke(r.id.ID())
		}
	}
	for ws, b := range m.config.Bindings {
		s := m.base
		s.ID = "workspace:" + ws
		s.TokenNamespace = ws
		s.ServiceAccount = b.SA
		s.Role = b.Role
		s.JWT = ""
		id, err := m.ids.Ensure(ctx, s)
		if err != nil {
			discard()
			return fmt.Errorf("workspace %s Broker identity initialization failed: %w", ws, err)
		}
		r, err := cache.New(id, s.Namespace, cache.Options{TTL: m.config.RequestTTL})
		if err != nil {
			_ = m.ids.Revoke(id.ID())
			discard()
			return fmt.Errorf("workspace %s Broker cache initialization failed: %w", ws, err)
		}
		next[ws] = &registration{id: id, resolver: r}
	}
	for _, r := range m.registrations {
		r.resolver.Close()
		_ = m.ids.Revoke(r.id.ID())
	}
	m.registrations = next
	return nil
}

// Stats reports the cache that serves workspace reads. Identity session
// caches are not on this path and must not be presented as request counters.
func (m *Manager) Stats() cache.Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var s cache.Stats
	for _, r := range m.registrations {
		part := r.resolver.Stats()
		s.Hit += part.Hit
		s.Miss += part.Miss
	}
	return s
}
func (m *Manager) Resolver(workspace string) *WorkspaceResolver {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if workspace == "" || m.registrations[workspace] == nil {
		return nil
	}
	return &WorkspaceResolver{Manager: m, Workspace: workspace}
}

type WorkspaceResolver struct {
	Manager   *Manager
	Workspace string
}

func (w WorkspaceResolver) Forget(ref backend.Reference) {
	m := w.Manager
	m.mu.RLock()
	defer m.mu.RUnlock()
	if r := m.registrations[w.Workspace]; r != nil {
		r.resolver.Forget(ref)
	}
}
func (w WorkspaceResolver) Resolve(ctx context.Context, refs []backend.Reference) ([]string, error) {
	m := w.Manager
	m.mu.RLock()
	r := m.registrations[w.Workspace]
	m.mu.RUnlock()
	if r == nil {
		return nil, backend.ErrForbidden
	}
	out, err := r.resolver.Resolve(ctx, refs)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.registrations[w.Workspace] != r {
		return nil, backend.ErrForbidden
	}
	return out, err
}
func (m *Manager) CloseBroker() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.registrations {
		r.resolver.Close()
		_ = m.ids.Revoke(r.id.ID())
	}
	m.registrations = map[string]*registration{}
}
