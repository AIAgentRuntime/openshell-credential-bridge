package tenants

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
)

// A registration owns one identity reference and its own refresh lifecycle.
type registration struct {
	id         Identity
	resolver   *cache.Resolver
	cancel     context.CancelFunc
	policyOnly bool
	fields     map[backend.Reference]bool
}

// EnableBroker is called before Start. Only platform configuration chooses
// which service account and role can represent a workspace.
func (m *Manager) EnableBroker(b config.Broker) {
	m.broker = b
	m.registrations = make(map[string]*registration)
}

func (m *Manager) validate(t *Tenant) error {
	if t.Workspace != "" {
		if !m.broker.Enabled || (t.Namespace != "" && t.Workspace != t.Namespace) {
			return errors.New("invalid workspace binding")
		}
		t.Namespace = t.Workspace
	}
	if !m.broker.Enabled {
		return validate(t)
	}
	b, ok := m.broker.Bindings[t.Namespace]
	if !ok || t.Token != "" || (t.SA != "" && t.SA != b.SA) || (t.Role != "" && t.Role != b.Role) {
		return errors.New("workspace identity not permitted")
	}
	// Only an explicit identity triple can opt into policy-only reads.
	// Empty mappings and legacy namespace-only records must fail closed.
	if t.Mapping == nil && t.Workspace != "" && t.SA != "" && t.Role != "" {
		return nil
	}
	t.SA, t.Role = b.SA, b.Role
	if len(t.Mapping) > 128 {
		return errors.New("at most 128 mappings per workspace")
	}
	for i := range t.Mapping {
		if t.Mapping[i].Rotation == "" {
			t.Mapping[i].Rotation = "60s"
		}
	}
	if err := validate(t); err != nil {
		return err
	}
	for _, e := range t.Mapping {
		if e.rot < time.Second {
			return errors.New("broker rotation must be at least 1s")
		}
		ref, err := hcv.ParseReference("hcv:" + strings.TrimPrefix(e.Path, "/v1/") + "#" + e.Key)
		if err != nil || ref.Mount != e.mount || ref.Path != e.logical || ref.Key != e.Key {
			return errors.New("invalid broker reference")
		}
	}
	return nil
}

// Upsert replaces exactly one workspace. The write lock covers the entire
// read-modify-write, including competing full replacements and deletions.
func (m *Manager) Upsert(ctx context.Context, t Tenant) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if !m.broker.Enabled {
		return errors.New("broker disabled")
	}
	list := []Tenant{t}
	m.mu.RLock()
	for ns, other := range m.tenants {
		if ns != t.Namespace {
			other.Mapping = append([]Entry(nil), other.Mapping...)
			list = append(list, other)
		}
	}
	m.mu.RUnlock()
	return m.replace(ctx, list)
}

// prepare creates only changed registrations. A failed persistence operation
// releases all provisional references and leaves the old routing intact.
func (m *Manager) prepare(ctx context.Context, next map[string]Tenant) (map[string]*registration, error) {
	pending := map[string]*registration{}
	for ns, t := range next {
		if reflect.DeepEqual(m.tenants[ns], t) {
			continue
		}
		id, err := m.ids.Ensure(ctx, m.identitySpec(t))
		if err != nil {
			m.discard(pending)
			return nil, errors.New("broker identity initialization failed")
		}
		// No secret cache on the RPC path. Revocation and ACL denials must
		// be observed even when a previous mapping for this workspace existed.
		resolver, err := cache.New(id, m.baseSpec.Namespace, cache.Options{TTL: m.broker.RequestTTL, StaleIfError: m.broker.StaleIfError, MaxEntries: 256})
		if err != nil {
			_ = m.ids.Revoke(id.ID())
			m.discard(pending)
			return nil, err
		}
		r := &registration{id: id, resolver: resolver, policyOnly: t.Workspace != "" && t.Mapping == nil, fields: map[backend.Reference]bool{}}
		for _, e := range t.Mapping {
			r.fields[backend.Reference{Mount: e.mount, Path: e.logical, Key: e.Key}] = true
		}
		pending[ns] = r
	}
	return pending, nil
}

func (m *Manager) discard(rs map[string]*registration) {
	for _, r := range rs {
		_ = m.ids.Revoke(r.id.ID())
	}
}

func (m *Manager) activate(next map[string]Tenant, pending map[string]*registration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ns, r := range m.registrations {
		if _, ok := next[ns]; !ok || pending[ns] != nil {
			r.cancel()
			delete(m.registrations, ns)
			delete(m.values, ns)
			_ = m.ids.Revoke(r.id.ID())
		}
	}
	m.tenants = next
	for ns, r := range pending {
		ctx, cancel := context.WithCancel(m.lifetime)
		r.cancel = cancel
		m.registrations[ns] = r
		for _, e := range next[ns].Mapping {
			m.spawnRefresh(ctx, next[ns], r.id, e)
		}
	}
}

func (m *Manager) Allows(ws string, ref backend.Reference) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.registrations[ws]
	return r != nil && (r.policyOnly || r.fields[ref])
}

// WorkspaceResolver is stable across PUT/DELETE. Never return a value from a
// registration that was replaced while a Vault read was in flight.
type WorkspaceResolver struct {
	Manager   *Manager
	Workspace string
}

func (w WorkspaceResolver) Forget(ref backend.Reference) {
	w.Manager.mu.RLock()
	defer w.Manager.mu.RUnlock()
	if r := w.Manager.registrations[w.Workspace]; r != nil {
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
	for _, ref := range refs {
		if !r.policyOnly && !r.fields[ref] {
			return nil, backend.ErrForbidden
		}
	}
	out, err := r.resolver.Resolve(ctx, refs)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.registrations[w.Workspace] != r {
		return nil, backend.ErrForbidden
	}
	return out, err
}

// CloseBroker releases every live registration after the API stops accepting writes.
func (m *Manager) CloseBroker() {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.activate(nil, nil)
}
