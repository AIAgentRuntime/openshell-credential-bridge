// Package active reconciles observed HCV hints through official metadata APIs.
// Hints are not an inventory of Gateway's hidden committed credential handles.
package active

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"sort"
	"sync"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/protobuf/proto"
)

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
	snapshot   []hintSnapshot // Nil only for the controlled cold bootstrap.
}
type observedHandle struct {
	observation  driver.HCVObservation
	lastObserved uint64
}

type hint struct {
	observedHandle
	// Gateway can replace a logical credential with a new handle before
	// retiring its old one. Retain other successful reads until retirement.
	alternates  map[storage.Key]observedHandle
	published   *[32]byte
	expected    *[32]byte // Digest targeted by the latest publication, including an in-flight one.
	fingerprint [32]byte
}
type hintSnapshot struct {
	owner  storage.Owner
	hint   *hint
	digest [32]byte
}
type providerState struct {
	fingerprint  [32]byte
	bootstrapped bool
	pending      *intent
}

// Controller supports one local Gateway/Bridge pair. Reconcile is serialized;
// callbacks only take mu briefly and never perform RPCs or wait for publication.
type Controller struct {
	Gateway        Gateway
	Driver         ReferenceDriver
	Workspaces     []string
	Interval       time.Duration
	Logger         *slog.Logger
	runMu          sync.Mutex
	mu             sync.Mutex
	hints          map[storage.Owner]*hint
	observationSeq uint64 // Protected by mu, including when capturing the cleanup cutoff.
	providers      map[string]*providerState
}

func (c *Controller) ObserveHCV(observations []driver.ResolvedHCV) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hints == nil {
		c.hints = make(map[storage.Owner]*hint)
	}
	for _, o := range observations {
		if o.Key.ObjectType != storage.TypeReference {
			continue
		}
		c.observationSeq++
		owner := o.Owner
		owner.ObjectID = ""
		previous := c.hints[owner]
		var alternates map[storage.Key]observedHandle
		if previous != nil {
			sameHandle := previous.observation.Key == o.Key
			known := previous.observedHandle
			if !sameHandle {
				known = previous.alternates[o.Key]
			}
			if known.observation.ResourceVersion > o.ResourceVersion {
				continue
			}
			if sameHandle && previous.observation == o.HCVObservation && (previous.expected == nil || *previous.expected == o.ValueDigest) {
				previous.lastObserved = c.observationSeq
				continue
			}
			alternates = previous.alternates
			if !sameHandle {
				if alternates == nil {
					alternates = make(map[storage.Key]observedHandle)
				}
				delete(alternates, o.Key)
				alternates[previous.observation.Key] = previous.observedHandle
			}
		}
		c.hints[owner] = &hint{observedHandle: observedHandle{o.HCVObservation, c.observationSeq}, alternates: alternates}
	}
}
func (c *Controller) InvalidateHCV(key storage.Key, throughVersion uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for owner, h := range c.hints {
		if h.observation.Key != key {
			if other, ok := h.alternates[key]; ok && other.observation.ResourceVersion <= throughVersion {
				delete(h.alternates, key)
			}
			continue
		}
		if h.observation.ResourceVersion > throughVersion {
			continue
		}
		if len(h.alternates) == 0 {
			delete(c.hints, owner)
			continue
		}
		// Use the most recently observed surviving handle. Start a new
		// baseline even if an earlier publication targeted this handle.
		var latest observedHandle
		for _, other := range h.alternates {
			if other.lastObserved > latest.lastObserved {
				latest = other
			}
		}
		delete(h.alternates, latest.observation.Key)
		c.hints[owner] = &hint{observedHandle: latest, alternates: h.alternates}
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
		// Gateway metadata can only retire observations that predate its lookup.
		c.mu.Lock()
		cutoff := c.observationSeq
		c.mu.Unlock()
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
		for owner, h := range c.hints {
			if owner.Workspace == ws && !current[providerKey(ws, owner.ProviderID)] && h.lastObserved <= cutoff {
				delete(c.hints, owner)
			}
		}
		c.mu.Unlock()
		for _, listed := range candidates {
			c.reconcileProvider(ctx, ws, listed, cutoff)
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
func (c *Controller) reconcileProvider(ctx context.Context, ws string, listed *model.Provider, cutoff uint64) {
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
	// GetProvider redacts values but retains the names of bound credentials.
	for k := range keys {
		if _, present := p.GetCredentials()[k]; !present {
			delete(keys, k)
		}
	}
	fp := contractFingerprint(p, profile)
	key := providerKey(ws, p.GetMetadata().GetId())
	state := c.providers[key]
	if state == nil || state.fingerprint != fp {
		state = &providerState{fingerprint: fp}
		c.providers[key] = state
		c.mu.Lock()
		for owner, h := range c.hints {
			if owner.Workspace == ws && owner.ProviderID == p.GetMetadata().GetId() {
				h.published = nil
				h.fingerprint = fp
			}
		}
		c.mu.Unlock()
	}
	c.mu.Lock()
	var owners []storage.Owner
	for owner, h := range c.hints {
		if owner.Workspace == ws && owner.ProviderID == p.GetMetadata().GetId() {
			if owner.Provider != p.GetMetadata().GetName() || !keys[owner.CredentialKey] {
				if h.lastObserved <= cutoff {
					delete(c.hints, owner)
				}
			} else {
				owners = append(owners, owner)
			}
		}
	}
	// Retire snapshots whose observed membership changed before any slow read.
	// Otherwise an empty index (or a failing surviving source) could retain
	// deleted observations forever in a Provider-level uncertain intent.
	if pending := state.pending; pending != nil && pending.snapshot != nil && !c.snapshotCurrent(pending.snapshot, p, keys) {
		resetSnapshot(pending.snapshot, c.hints)
		state.pending = nil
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
			credentialKey = k
			break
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
	// Cold intent carries no source snapshot; normal observation starts its own
	// safe baseline nudge, preserving the existing two-step cold contract.
	if state.pending != nil && state.pending.snapshot == nil {
		state.pending = nil
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].CredentialKey < owners[j].CredentialKey })
	c.reconcileHints(ctx, p, fp, state, owners, keys)
}
func target(p *model.Provider, key string) gateway.Target {
	m := p.GetMetadata()
	return gateway.Target{Workspace: m.GetWorkspace(), ProviderID: m.GetId(), ProviderName: m.GetName(), ProviderType: p.GetType(), CredentialKey: key}
}

// snapshotCurrent requires mu. A callback can replace/remove an observation or
// add a sibling while reads/publication are in flight. Such a partial snapshot
// must never confirm a complete Provider baseline.
func (c *Controller) snapshotCurrent(snapshot []hintSnapshot, p *model.Provider, keys map[string]bool) bool {
	meta := p.GetMetadata()
	eligible := func(owner storage.Owner) bool {
		return owner.Workspace == meta.GetWorkspace() && owner.ProviderID == meta.GetId() &&
			owner.Provider == meta.GetName() && keys[owner.CredentialKey]
	}
	for _, sample := range snapshot {
		if !eligible(sample.owner) || c.hints[sample.owner] != sample.hint {
			return false
		}
	}
	count := 0
	for owner := range c.hints {
		if eligible(owner) {
			count++
		}
	}
	return count == len(snapshot)
}
func sameSnapshot(a, b []hintSnapshot) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A partially invalidated intent may already have delivered a sibling value.
// Surviving observations must reconcile again even if their source went A→B→A.
func resetSnapshot(snapshot []hintSnapshot, hints map[storage.Owner]*hint) {
	for _, sample := range snapshot {
		if hints[sample.owner] == sample.hint {
			sample.hint.published = nil
		}
	}
}
func confirmSnapshot(snapshot []hintSnapshot) {
	for _, sample := range snapshot {
		digest := sample.digest
		sample.hint.published = &digest
	}
}
func (c *Controller) reconcileHints(ctx context.Context, p *model.Provider, fp [32]byte, state *providerState, owners []storage.Owner, keys map[string]bool) {
	c.mu.Lock()
	snapshot := make([]hintSnapshot, 0, len(owners))
	for _, owner := range owners {
		h := c.hints[owner]
		if h == nil {
			c.mu.Unlock()
			return
		}
		if h.fingerprint != fp {
			h.fingerprint = fp
			h.published = nil
		}
		snapshot = append(snapshot, hintSnapshot{owner: owner, hint: h})
	}
	c.mu.Unlock()
	// Prewarm every observed ordinary source before any marker can trigger
	// Gateway re-entry. No read result is itself publication evidence.
	for i := range snapshot {
		value, err := c.Driver.ReadObservedHCV(ctx, snapshot[i].hint.observation)
		if err != nil || ctx.Err() != nil {
			c.logFailure(snapshot[i].owner.Workspace, "HCV hint fresh read failed")
			return
		}
		snapshot[i].digest = sha256.Sum256([]byte(value))
	}
	current, err := c.Gateway.GetProvider(ctx, p.GetMetadata().GetWorkspace(), p.GetMetadata().GetName())
	if err != nil || !sameProvider(p, current) || current.GetMetadata().GetResourceVersion() != p.GetMetadata().GetResourceVersion() {
		return
	}
	latest, err := c.Gateway.GetProviderProfileAtScope(ctx, p.GetProfileWorkspace(), p.GetType())
	if err != nil || contractFingerprint(current, latest) != fp || ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	if !c.snapshotCurrent(snapshot, current, keys) {
		c.mu.Unlock()
		return
	}
	if pending := state.pending; pending != nil {
		if current.GetConfig()[gateway.HCVGenerationConfig] == pending.generation && current.GetMetadata().GetResourceVersion() > pending.revision {
			// Accepted lost response confirms only the exact saved snapshot; a
			// newly read change below still requires its own single publication.
			if c.snapshotCurrent(pending.snapshot, current, keys) {
				confirmSnapshot(pending.snapshot)
			} else {
				resetSnapshot(pending.snapshot, c.hints)
			}
			state.pending = nil
		} else if pending.revision != current.GetMetadata().GetResourceVersion() || !sameSnapshot(pending.snapshot, snapshot) {
			state.pending = nil
			// The uncertain old intent may have delivered an intermediate value.
			// Even a return to a former baseline needs a new marker (A→B→A).
			for _, sample := range snapshot {
				sample.hint.published = nil
			}
		}
	}
	changed := false
	for _, sample := range snapshot {
		if sample.hint.published == nil || *sample.hint.published != sample.digest {
			changed = true
			break
		}
	}
	if !changed {
		c.mu.Unlock()
		return
	}
	if state.pending == nil {
		generation, err := gateway.NewHCVGeneration()
		if err != nil {
			c.mu.Unlock()
			return
		}
		for _, sample := range snapshot {
			digest := sample.digest
			sample.hint.expected = &digest
		}
		state.pending = &intent{revision: current.GetMetadata().GetResourceVersion(), generation: generation, snapshot: snapshot}
	}
	pending := state.pending
	c.mu.Unlock()
	// No controller lock across RPC: delivery can synchronously Resolve.
	err = c.Gateway.PublishHCVHint(ctx, target(current, owners[0].CredentialKey), pending.revision, pending.generation)
	c.mu.Lock()
	defer c.mu.Unlock()
	if state.pending != pending {
		return
	}
	if !c.snapshotCurrent(pending.snapshot, current, keys) {
		resetSnapshot(pending.snapshot, c.hints)
		state.pending = nil
		return
	}
	if err == nil {
		if c.Logger != nil {
			c.Logger.Info("HCV metadata nudge accepted; application not confirmed", "workspace", current.GetMetadata().GetWorkspace(), "provider", current.GetMetadata().GetName())
		}
		confirmSnapshot(pending.snapshot)
		state.pending = nil
	}
}
