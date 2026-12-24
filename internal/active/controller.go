// Package active reconciles observed HCV hints through official metadata APIs.
// Hints are not an inventory of Gateway's hidden committed credential handles.
package active

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"sync"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/protobuf/proto"
)

const maxWorkspaceEntries = 20000

type Gateway interface {
	ListWorkspaceProviders(context.Context, string, string) ([]*model.Provider, string, error)
	GetProvider(context.Context, string, string) (*model.Provider, error)
	GetProviderProfileAtScope(context.Context, string, string) (*pb.ProviderProfile, error)
	PublishHCVHint(context.Context, gateway.Target, uint64, string) error
}
type ReferenceDriver interface {
	ReadObservedHCV(context.Context, driver.HCVObservation) (string, error)
}

type intent struct {
	revision   uint64
	generation string
	digest     [32]byte
}
type hint struct {
	observation driver.HCVObservation
	published   *[32]byte
	pending     *intent
	fingerprint [32]byte
}
type providerState struct {
	fingerprint  [32]byte
	bootstrapped bool
	pending      *intent
}

// Controller supports one local Gateway/Bridge pair. Reconcile is serialized;
// callbacks only take mu briefly and never perform RPCs or wait for publication.
type Controller struct {
	Gateway    Gateway
	Driver     ReferenceDriver
	Workspaces []string
	Interval   time.Duration
	Logger     *slog.Logger
	runMu      sync.Mutex
	mu         sync.Mutex
	hints      map[storage.Owner]*hint
	providers  map[string]*providerState
}

func (c *Controller) ObserveHCV(observations []driver.HCVObservation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hints == nil {
		c.hints = make(map[storage.Owner]*hint)
	}
	for _, o := range observations {
		if o.Key.ObjectType != storage.TypeReference {
			continue
		}
		owner := o.Owner
		owner.ObjectID = ""
		previous := c.hints[owner]
		if previous != nil && previous.observation == o {
			continue
		}
		if previous == nil {
			count := 0
			for key := range c.hints {
				if key.Workspace == owner.Workspace {
					count++
				}
			}
			if count >= maxWorkspaceEntries {
				continue
			}
		}
		c.hints[owner] = &hint{observation: o}
	}
}
func (c *Controller) InvalidateHCV(key storage.Key) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for owner, h := range c.hints {
		if h.observation.Key == key {
			delete(c.hints, owner)
		}
	}
}
func (c *Controller) Run(ctx context.Context) {
	if c.Interval <= 0 {
		return
	}
	c.Reconcile(ctx)
	ticker := time.NewTicker(c.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.Reconcile(ctx)
		}
	}
}
func (c *Controller) logFailure(workspace, event string) {
	if c.Logger != nil {
		c.Logger.Warn(event, "workspace", workspace)
	}
}
func (c *Controller) Reconcile(ctx context.Context) {
	c.runMu.Lock()
	defer c.runMu.Unlock()
	if c.Interval <= 0 || ctx.Err() != nil {
		return
	}
	if c.providers == nil {
		c.providers = make(map[string]*providerState)
	}
	for _, ws := range c.Workspaces {
		candidates, complete := c.list(ctx, ws)
		if !complete {
			c.logFailure(ws, "HCV hint discovery incomplete")
			continue
		}
		current := make(map[string]bool)
		for _, p := range candidates {
			current[providerKey(ws, p.GetMetadata().GetId())] = true
		}
		for key := range c.providers {
			if !current[key] && len(key) > len(ws) && key[:len(ws)+1] == ws+"/" {
				delete(c.providers, key)
			}
		}
		c.mu.Lock()
		for owner := range c.hints {
			if owner.Workspace == ws && !current[providerKey(ws, owner.ProviderID)] {
				delete(c.hints, owner)
			}
		}
		c.mu.Unlock()
		for _, listed := range candidates {
			c.reconcileProvider(ctx, ws, listed)
		}
	}
}
func providerKey(ws, id string) string { return ws + "/" + id }
func (c *Controller) list(ctx context.Context, ws string) ([]*model.Provider, bool) {
	var providers []*model.Provider
	seen := make(map[string]bool)
	ids := make(map[string]bool)
	page := ""
	for {
		batch, next, err := c.Gateway.ListWorkspaceProviders(ctx, ws, page)
		if err != nil || ctx.Err() != nil {
			return nil, false
		}
		for _, p := range batch {
			m := p.GetMetadata()
			if m.GetWorkspace() != ws || m.GetId() == "" || m.GetName() == "" || ids[m.GetId()] {
				return nil, false
			}
			ids[m.GetId()] = true
			providers = append(providers, p)
		}
		if len(providers) > maxWorkspaceEntries {
			return nil, false
		}
		if next == "" {
			return providers, true
		}
		if seen[next] {
			return nil, false
		}
		seen[next] = true
		page = next
	}
}
func sameProvider(a, b *model.Provider) bool {
	x, y := a.GetMetadata(), b.GetMetadata()
	return x.GetId() != "" && x.GetId() == y.GetId() && x.GetName() == y.GetName() && x.GetWorkspace() == y.GetWorkspace() && a.GetType() == b.GetType() && a.GetProfileWorkspace() == b.GetProfileWorkspace()
}

// stableKeys is logical opt-in, never proof that a hidden handle is HCV.
// Any refresh/token-owned or ambiguous key is excluded independently of cold
// PKJWT registry population. A malformed private-JWT declaration also excludes.
func stableKeys(profile *pb.ProviderProfile) map[string]bool {
	keys := make(map[string]bool)
	counts := make(map[string]int)
	for _, credential := range profile.GetCredentials() {
		eligible := credential.GetStablePlaceholder() && credential.GetRefresh() == nil && credential.GetTokenGrant() == nil && len(credential.GetTokenGrantOwners()) == 0 && profile.GetAnnotations()["openshell.ai/credential-bridge/v1/credentials."+credential.GetName()+".kind"] == ""
		for _, key := range credential.GetEnvVars() {
			counts[key]++
			if eligible && key != "" {
				keys[key] = true
			}
		}
	}
	for key := range keys {
		if counts[key] != 1 {
			delete(keys, key)
		}
	}
	return keys
}
func contractFingerprint(p *model.Provider, profile *pb.ProviderProfile) [32]byte {
	data, _ := proto.MarshalOptions{Deterministic: true}.Marshal(profile)
	return sha256.Sum256(append([]byte(p.GetType()+"\x00"+p.GetProfileWorkspace()+"\x00"), data...))
}
func (c *Controller) reconcileProvider(ctx context.Context, ws string, listed *model.Provider) {
	p, err := c.Gateway.GetProvider(ctx, ws, listed.GetMetadata().GetName())
	if err != nil || !sameProvider(listed, p) || p.GetMetadata().GetResourceVersion() == 0 {
		return
	}
	if p.GetProfileWorkspace() != "" && p.GetProfileWorkspace() != ws {
		return
	}
	profile, err := c.Gateway.GetProviderProfileAtScope(ctx, p.GetProfileWorkspace(), p.GetType())
	if err != nil || profile.GetId() != p.GetType() {
		return
	}
	keys := stableKeys(profile)
	fp := contractFingerprint(p, profile)
	key := providerKey(ws, p.GetMetadata().GetId())
	state := c.providers[key]
	if state == nil || state.fingerprint != fp {
		state = &providerState{fingerprint: fp}
		c.providers[key] = state
		c.mu.Lock()
		for owner, h := range c.hints {
			if owner.Workspace == ws && owner.ProviderID == p.GetMetadata().GetId() {
				h.pending = nil
				h.published = nil
				h.fingerprint = fp
			}
		}
		c.mu.Unlock()
	}
	c.mu.Lock()
	var owners []storage.Owner
	for owner := range c.hints {
		if owner.Workspace == ws && owner.ProviderID == p.GetMetadata().GetId() {
			if owner.Provider != p.GetMetadata().GetName() || !keys[owner.CredentialKey] {
				delete(c.hints, owner)
			} else {
				owners = append(owners, owner)
			}
		}
	}
	c.mu.Unlock()
	if len(keys) == 0 {
		return
	}
	if len(owners) == 0 {
		// One controlled cold nudge per UID/contract, not per self-created RV. Failed
		// delivery is rebuilt by official Gateway; no targets may remain idle.
		if state.bootstrapped {
			return
		}
		credentialKey := ""
		for k := range keys {
			if _, ok := p.GetCredentials()[k]; ok {
				credentialKey = k
				break
			}
		}
		if credentialKey == "" {
			return
		}
		if state.pending != nil && p.GetConfig()[gateway.HCVGenerationConfig] == state.pending.generation && p.GetMetadata().GetResourceVersion() > state.pending.revision {
			state.bootstrapped = true
			state.pending = nil
			return
		}
		if state.pending != nil && state.pending.revision != p.GetMetadata().GetResourceVersion() {
			state.pending = nil
		}
		if state.pending == nil {
			generation, err := gateway.NewHCVGeneration()
			if err != nil {
				return
			}
			state.pending = &intent{revision: p.GetMetadata().GetResourceVersion(), generation: generation}
		}
		if c.Gateway.PublishHCVHint(ctx, target(p, credentialKey), state.pending.revision, state.pending.generation) == nil {
			state.bootstrapped = true
			state.pending = nil
		}
		return
	}
	state.bootstrapped = true
	for _, owner := range owners {
		c.reconcileHint(ctx, p, fp, owner)
	}
}
func target(p *model.Provider, key string) gateway.Target {
	m := p.GetMetadata()
	return gateway.Target{Workspace: m.GetWorkspace(), ProviderID: m.GetId(), ProviderName: m.GetName(), ProviderType: p.GetType(), CredentialKey: key}
}
func (c *Controller) reconcileHint(ctx context.Context, p *model.Provider, fp [32]byte, owner storage.Owner) {
	c.mu.Lock()
	h := c.hints[owner]
	c.mu.Unlock()
	if h == nil {
		return
	}
	value, err := c.Driver.ReadObservedHCV(ctx, h.observation)
	if err != nil || ctx.Err() != nil {
		c.logFailure(owner.Workspace, "HCV hint fresh read failed")
		return
	}
	digest := sha256.Sum256([]byte(value))
	// Revalidate metadata and profile after the slow fresh read. Never submit
	// stale RV intent as a new update or keep polling a removed opt-in contract.
	current, err := c.Gateway.GetProvider(ctx, owner.Workspace, owner.Provider)
	if err != nil || !sameProvider(p, current) || current.GetMetadata().GetResourceVersion() != p.GetMetadata().GetResourceVersion() {
		return
	}
	latest, err := c.Gateway.GetProviderProfileAtScope(ctx, p.GetProfileWorkspace(), p.GetType())
	if err != nil || contractFingerprint(current, latest) != fp || !stableKeys(latest)[owner.CredentialKey] {
		return
	}
	c.mu.Lock()
	if c.hints[owner] != h {
		c.mu.Unlock()
		return
	}
	if h.fingerprint != fp {
		h.fingerprint = fp
		h.pending = nil
		h.published = nil
	}
	if h.pending != nil {
		if current.GetConfig()[gateway.HCVGenerationConfig] == h.pending.generation && current.GetMetadata().GetResourceVersion() > h.pending.revision {
			d := h.pending.digest
			h.published = &d
			h.pending = nil
		} else if h.pending.digest != digest || h.pending.revision != current.GetMetadata().GetResourceVersion() {
			h.pending = nil
			h.published = nil
		}
	}
	if h.published != nil && *h.published == digest {
		c.mu.Unlock()
		return
	}
	if h.pending == nil {
		generation, err := gateway.NewHCVGeneration()
		if err != nil {
			c.mu.Unlock()
			return
		}
		h.pending = &intent{revision: current.GetMetadata().GetResourceVersion(), generation: generation, digest: digest}
	}
	pending := *h.pending
	c.mu.Unlock()
	// No controller lock across this RPC: Gateway delivery can re-enter Resolve.
	err = c.Gateway.PublishHCVHint(ctx, target(current, owner.CredentialKey), pending.revision, pending.generation)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hints[owner] != h || h.pending == nil || *h.pending != pending {
		return
	}
	if err == nil {
		if c.Logger != nil {
			c.Logger.Info("HCV metadata nudge accepted; application not confirmed", "workspace", owner.Workspace, "provider", owner.Provider)
		}
		d := pending.digest
		h.published = &d
		h.pending = nil
	}
}
