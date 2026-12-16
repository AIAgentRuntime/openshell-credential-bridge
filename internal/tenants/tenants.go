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
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/identity"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

// Type is the object type used to persist the mapping config in the
// credential store (sqlite/postgres/memory alike).
const Type = "bridge.tenant-mapping"

const configID = "all" // one row holds the whole JSON array

// Inject names a Gateway provider credential to refresh when the mapped Vault
// value changes: the Bridge re-submits the entry's hcv: reference through
// UpdateProvider, so the Gateway re-resolves it and delivers the new value to
// attached sandboxes. Workspace is the tenant namespace.
type Inject struct {
	Provider   string `json:"provider"`
	Credential string `json:"credential"`
}

type Entry struct {
	Key      string   `json:"key"`
	Path     string   `json:"path"`     // full KV v2 path: /v1/<mount>/data/<logical>
	Rotation string   `json:"rotation"` // Go duration, e.g. "60s"
	Inject   []Inject `json:"inject,omitempty"`

	rot     time.Duration
	mount   string
	logical string
}

// Reference is the hcv: reference for this entry's Vault field.
func (e Entry) Reference() string {
	return "hcv:" + e.mount + "/data/" + e.logical + "#" + e.Key
}

type Tenant struct {
	Workspace string  `json:"workspace,omitempty"`
	Namespace string  `json:"namespace"`
	SA        string  `json:"sa"`
	Token     string  `json:"token,omitempty"` // static mode only, forbidden in broker mode
	Role      string  `json:"role"`            // Vault role; empty = Namespace
	Mapping   []Entry `json:"mapping"`
}

// Redacted is the externally visible shape: never returns tokens.
type Redacted struct {
	Workspace string  `json:"workspace,omitempty"`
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
	seenInject := map[Inject]bool{}
	for i, target := range e.Inject {
		if strings.TrimSpace(target.Provider) == "" || strings.TrimSpace(target.Credential) == "" {
			return fmt.Errorf("%w: inject %d requires provider and credential", ErrInvalid, i)
		}
		if seenInject[target] {
			return fmt.Errorf("%w: duplicate inject %q %q", ErrInvalid, target.Provider, target.Credential)
		}
		seenInject[target] = true
	}
	if len(e.Inject) != 0 {
		if _, err := hcv.ParseReference(e.Reference()); err != nil {
			return fmt.Errorf("%w: mapping key %q cannot form an hcv reference for inject", ErrInvalid, e.Key)
		}
	}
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

// Identity is the read surface of an onboarded tenant's Vault persona.
// Resolver optionally exposes the persona's cached read path, so the driver can
// resolve hcv: references under this tenant's own Vault identity and policy
// instead of vault.auth.role. Nil, or an implementation without the method,
// leaves the driver on its default resolver.
type Identity interface {
	ID() string
	Read(ctx context.Context, mount, path string) (map[string]any, error)
}

// TenantResolver is the optional cached-read surface of an Identity: what the
// Credential Driver needs from an onboarded tenant's persona to resolve
// hcv: references under that tenant's own Vault identity.
type TenantResolver interface {
	Resolve(ctx context.Context, refs []backend.Reference) ([]string, error)
	Forget(ref backend.Reference)
}

// The Identity Manager's concrete persona must satisfy TenantResolver; a
// missing method would silently leave every onboarded workspace on the
// default resolver.
var _ TenantResolver = (*identity.Identity)(nil)

// InjectRequest asks the Gateway to re-deliver one provider credential from
// its hcv: reference after the referenced Vault value changed.
type InjectRequest struct {
	Workspace  string
	Provider   string
	Credential string
	Reference  string
}

// Injector pushes one provider credential update to the Gateway.
type Injector func(ctx context.Context, req InjectRequest) error

// Ensurer is the identity-management surface the Secret Provider needs:
// onboarding Ensures a per-tenant identity, offboarding Revokes it.
type Ensurer interface {
	Ensure(ctx context.Context, spec identity.Spec) (Identity, error)
	Revoke(id string) error
}

// Sealer encrypts the persisted config at rest; tenant service-account
// tokens never sit in the store in plaintext. nil keeps plaintext (test and
// legacy rows); the driver always installs the KEK codec.
type Sealer interface {
	Seal(key storage.Key, owner storage.Owner, value string) ([]byte, error)
	Open(key storage.Key, owner storage.Owner, payload []byte) (string, error)
}

type Manager struct {
	writeMu       sync.Mutex
	broker        config.Broker
	registrations map[string]*registration
	lifetime      context.Context
	version       uint64
	store         storage.ObjectStore
	ids           Ensurer
	baseSpec      identity.Spec
	sealer        Sealer
	injector      Injector

	mu         sync.RWMutex
	adminToken string // bearer token for the management API; empty rejects all
	tenants    map[string]Tenant
	idsLive    map[string]Identity // namespace -> identity
	values     map[string]map[string]any
	stop       context.CancelFunc
}

func New(store storage.ObjectStore, ids Ensurer, base identity.Spec) *Manager {
	return &Manager{lifetime: context.Background(), store: store, ids: ids, baseSpec: base, tenants: map[string]Tenant{}, idsLive: map[string]Identity{}, values: map[string]map[string]any{}}
}

// SetSealer installs KEK-backed encryption for the persisted config.
func (m *Manager) SetSealer(s Sealer) { m.sealer = s }

// SetInjector installs the Gateway push used by entries with an inject target.
// Nil disables injection; Replace rejects inject targets while it is nil.
func (m *Manager) SetInjector(fn Injector) {
	m.mu.Lock()
	m.injector = fn
	m.mu.Unlock()
}

// SetAuthToken installs the bearer token the management API requires.
func (m *Manager) SetAuthToken(token string) {
	m.mu.Lock()
	m.adminToken = token
	m.mu.Unlock()
}

var sealerOwner = storage.Owner{Workspace: "tenants"}

func (m *Manager) configKey() storage.Key {
	id := configID
	if m.broker.Enabled {
		id = "broker-v1"
	}
	return storage.Key{ObjectType: Type, ID: id}
}

// readConfig loads and (when sealed) decrypts the persisted tenant config.
func (m *Manager) readConfig(ctx context.Context) ([]Tenant, error) {
	obj, err := m.store.Get(ctx, m.configKey())
	if err != nil {
		return nil, err
	}
	m.version = obj.ResourceVersion
	body := string(obj.Payload)
	if m.sealer != nil {
		opened, err := m.sealer.Open(m.configKey(), sealerOwner, obj.Payload)
		if err != nil {
			return nil, fmt.Errorf("persisted tenant config cannot be decrypted: %w", err)
		}
		body = opened
	}
	var list []Tenant
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		return nil, fmt.Errorf("persisted tenant config is corrupt: %w", err)
	}
	return list, nil
}

// identitySpec derives the tenant's identity spec from the base (address,
// namespace default, CA, mount, timeouts) plus the tenant's own role and
// optional foreign service-account JWT.
func (m *Manager) identitySpec(t Tenant) identity.Spec {
	s := m.baseSpec
	s.ID = "ns:" + t.Namespace
	s.Role = t.Role
	s.JWT = t.Token
	if m.broker.Enabled {
		s.TokenNamespace = t.Namespace
		s.ServiceAccount = t.SA
	}
	return s
}

// Start loads persisted config (if any) and keeps values fresh in memory.
func (m *Manager) Start(ctx context.Context) error {
	m.lifetime = ctx
	if m.broker.PolicyOnly {
		// Deployment config is authoritative. Never restore registrations
		// left in storage by a previous mapping-based installation.
		next := make(map[string]Tenant, len(m.broker.Bindings))
		for ws, b := range m.broker.Bindings {
			next[ws] = Tenant{Workspace: ws, Namespace: ws, SA: b.SA, Role: b.Role}
		}
		pending, err := m.prepare(ctx, next)
		if err != nil {
			return err
		}
		m.activate(next, pending)
		return nil
	}
	list, err := m.readConfig(ctx)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil
		}
		return err
	}
	if m.broker.Enabled {
		next, err := m.validateList(list)
		if err != nil {
			return err
		}
		pending, err := m.prepare(ctx, next)
		if err != nil {
			return err
		}
		m.activate(next, pending)
		return nil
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
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	return m.replace(ctx, list)
}

func (m *Manager) validateList(list []Tenant) (map[string]Tenant, error) {
	m.mu.RLock()
	hasInjector := m.injector != nil
	m.mu.RUnlock()
	byName := map[string]Tenant{}
	for i := range list {
		t := &list[i]
		if err := m.validate(t); err != nil {
			return nil, fmt.Errorf("tenant %d: %w", i, err)
		}
		if _, dup := byName[t.Namespace]; dup {
			return nil, fmt.Errorf("%w: duplicate namespace %q", ErrInvalid, t.Namespace)
		}
		for _, e := range t.Mapping {
			if len(e.Inject) != 0 && !hasInjector {
				return nil, fmt.Errorf("%w: mapping %q uses inject but vaultInject.enabled is false", ErrInvalid, e.Key)
			}
		}
		byName[t.Namespace] = *t
	}
	return byName, nil
}

func (m *Manager) replace(ctx context.Context, list []Tenant) error {
	if m.broker.PolicyOnly {
		return errors.New("workspace bindings are deployment managed")
	}
	byName, err := m.validateList(list)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(list)
	if err != nil {
		return err
	}
	key := m.configKey()
	condition := storage.Condition{MustCreate: true}
	if m.broker.Enabled {
		if m.version > 0 {
			rv := m.version
			condition = storage.Condition{ExpectedResourceVersion: &rv}
		}
	} else if obj, err := m.store.Get(ctx, key); err == nil {
		condition = storage.Condition{ExpectedResourceVersion: &obj.ResourceVersion}
	} else if !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	body := payload
	if m.sealer != nil {
		sealed, err := m.sealer.Seal(key, sealerOwner, string(payload))
		if err != nil {
			return err
		}
		body = sealed
	}
	var pending map[string]*registration
	if m.broker.Enabled {
		pending, err = m.prepare(ctx, byName)
		if err != nil {
			return err
		}
	}
	if err := m.store.Put(ctx, storage.Write{
		Object:    storage.Object{Key: key, Payload: body},
		Condition: condition,
	}); err != nil {
		m.discard(pending)
		return err
	}
	if m.broker.Enabled {
		m.version++
		m.activate(byName, pending)
		return nil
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

// restartRefreshLocked revokes removed tenants' identities, Ensures the
// current set's identities, and starts fresh refreshers. Callers hold m.mu.
func (m *Manager) restartRefreshLocked(ctx context.Context) {
	if m.stop != nil {
		m.stop()
	}
	// Release every live tenant identity before re-ensuring. A tenant may be
	// removed, or its role/token may have changed; a changed Spec cannot reuse
	// a live ID, and each Ensure below needs one fresh reference.
	for ns, id := range m.idsLive {
		_ = m.ids.Revoke(id.ID())
		delete(m.idsLive, ns)
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	m.stop = cancel
	for _, t := range m.tenants {
		id, err := m.ids.Ensure(ctx, m.identitySpec(t))
		if err != nil {
			// A broken identity must not kill the whole manager; values stay
			// empty and the next Replace or process start retries.
			continue
		}
		m.idsLive[t.Namespace] = id
		for _, e := range t.Mapping {
			m.spawnRefresh(runCtx, t, id, e)
		}
	}
}

func (m *Manager) spawnRefresh(ctx context.Context, t Tenant, reader Identity, e Entry) {
	go func() {
		pushed := map[Inject]string{} // last value delivered to each inject target
		m.refreshOnce(ctx, t, reader, e, pushed)
		tk := time.NewTicker(e.rot)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				m.refreshOnce(ctx, t, reader, e, pushed)
			}
		}
	}()
}

func (m *Manager) refreshOnce(ctx context.Context, t Tenant, reader Identity, e Entry, pushed map[Inject]string) {
	data, err := reader.Read(ctx, e.mount, e.logical)
	if ctx.Err() != nil {
		return
	}
	v, ok := data[e.Key]
	m.mu.Lock()
	if err != nil || !ok {
		// Broker mode fails closed: a field that no longer reads is dropped so
		// resolution cannot serve a stale secret. Mapping mode keeps the last
		// good value for the ticker to retry.
		if m.broker.Enabled {
			delete(m.values[t.Namespace], e.Key)
		}
		m.mu.Unlock()
		return
	}
	if m.values[t.Namespace] == nil {
		m.values[t.Namespace] = map[string]any{}
	}
	m.values[t.Namespace][e.Key] = v
	injector := m.injector
	m.mu.Unlock()
	if injector == nil || len(e.Inject) == 0 {
		return
	}
	current := injectValue(v)
	ref := e.Reference()
	for _, target := range e.Inject {
		if pushed[target] == current {
			continue
		}
		if err := injector(ctx, InjectRequest{Workspace: t.Namespace, Provider: target.Provider, Credential: target.Credential, Reference: ref}); err != nil {
			continue // retry on the next rotation tick
		}
		pushed[target] = current
	}
}

func injectValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if b, err := json.Marshal(v); err == nil {
		return string(b)
	}
	return fmt.Sprint(v)
}

// Remove deletes one tenant: its config row, identity and cached values.
func (m *Manager) Remove(ctx context.Context, namespace string) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.broker.Enabled {
		if _, ok := m.tenants[namespace]; !ok {
			return storage.ErrNotFound
		}
		var kept []Tenant
		for ns, t := range m.tenants {
			if ns != namespace {
				t.Mapping = append([]Entry(nil), t.Mapping...)
				kept = append(kept, t)
			}
		}
		return m.replace(ctx, kept)
	}
	list, err := m.readConfig(ctx)
	if err != nil {
		return err
	}
	kept := list[:0:0]
	found := false
	for _, t := range list {
		if t.Namespace == namespace {
			found = true
			continue
		}
		kept = append(kept, t)
	}
	if !found {
		return storage.ErrNotFound
	}
	return m.replace(ctx, kept)
}

// Redacted lists the configured tenants without tokens.
func (m *Manager) Redacted() []Redacted {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Redacted, 0, len(m.tenants))
	for _, t := range m.tenants {
		out = append(out, Redacted{Workspace: t.Workspace, Namespace: t.Namespace, SA: t.SA, Role: t.Role, Mapping: t.Mapping})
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

// Resolver exposes an onboarded tenant's own cached Vault read path, so the
// driver resolves that workspace's hcv: references under the tenant's Vault
// identity and policy instead of vault.auth.role. It returns nil when the
// tenant is not onboarded or its identity could not be created, leaving the
// driver on its default resolver.
func (m *Manager) Resolver(workspace string) TenantResolver {
	m.mu.RLock()
	id, ok := m.idsLive[workspace]
	m.mu.RUnlock()
	if !ok || id == nil {
		return nil
	}
	tr, ok := id.(TenantResolver)
	if !ok {
		return nil
	}
	return tr
}

// ResolverFor picks the identity a workspace's hcv: references resolve under.
// The tenant identity wins once its namespace is onboarded. Onboarded is true
// for an API-managed workspace even when its identity is unavailable, so the
// caller can fail closed instead of falling back to a config-declared role.
func (m *Manager) ResolverFor(workspace string, fallback TenantResolver) (resolved TenantResolver, onboarded bool) {
	if _, managed := m.WorkspacePrefixes(workspace); managed {
		return m.Resolver(workspace), true
	}
	return fallback, false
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
