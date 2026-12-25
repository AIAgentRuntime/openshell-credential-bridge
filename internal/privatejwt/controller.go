package privatejwt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultRefreshBefore        = 60 * time.Second
	defaultTokenTimeout         = 5 * time.Second
	gatewayRetryMin             = time.Second
	gatewayRetryMax             = time.Minute
	defaultProviderPollInterval = time.Minute
)

type registrationKey struct {
	profileID      string
	registrationID string
}

// Registration binds one reusable Bridge registration to Vault references.
// References are validated by config before construction and are never logged.
type Registration struct {
	ProfileID             string
	ID                    string
	SourceMode            string
	PrivateKeyRef         string
	TokenEndpoint         string
	ClientID              string
	Audience              string
	AssertionAlgorithm    string
	CertificateThumbprint string
	Scope                 string
	CredentialKey         string
	AccessTokenRef        string
	AssertionTTL          time.Duration
	RefreshBefore         time.Duration
	TokenTimeout          time.Duration
}

// Gateway is the small discovery/publication surface used by the controller.
// gateway.Client is the production implementation; tests use generated fake
// OpenShell gRPC services behind this interface.
type Gateway interface {
	ListProviders(context.Context, string) ([]*datamodel.Provider, string, error)
	GetProviderProfile(context.Context, string, string) (*openshell.ProviderProfile, error)
	Preflight(context.Context, gateway.Target) (*datamodel.Provider, error)
	PublishGeneration(context.Context, gateway.Target, time.Time) error
}

// Reader resolves an authorized private-key reference for a workspace and source mode.
type Reader interface {
	Read(context.Context, string, string, string) (string, error)
}

// Writer is retained for source compatibility with the previous Vault-output
// controller contract. The memory-token controller never invokes it.
type Writer interface {
	Write(context.Context, string, string, string) error
}

// Workspace contains a concrete Gateway client and no provider-instance state.
type Workspace struct {
	Name         string
	PollInterval time.Duration
	Gateway      Gateway
}

type instanceKey struct {
	workspace     string
	providerID    string
	credentialKey string
}

type outputKey struct {
	workspace   string
	profileID   string
	fingerprint string
	reference   string
}

func identityKey(workspace string, contract Contract, registration Registration) outputKey {
	return outputKey{workspace: workspace, profileID: contract.ProfileID, fingerprint: contract.Fingerprint, reference: registration.AccessTokenRef}
}

func bindingChanged(current, next instance) bool {
	return current.contract.Fingerprint != next.contract.Fingerprint ||
		current.registration.AccessTokenRef != next.registration.AccessTokenRef ||
		current.contract.CredentialKey != next.contract.CredentialKey ||
		current.contract.CredentialName != next.contract.CredentialName
}

func (c *Controller) registerBindings(key instanceKey, inst instance) error {
	refresh := func(ctx context.Context) (tokenregistry.Value, error) {
		return c.ensureToken(ctx, key, false, "memory_resolve")
	}
	for _, envVar := range credentialKeys(inst.contract) {
		owner := tokenregistry.Owner{Workspace: key.workspace, ProviderID: key.providerID, Provider: inst.target.ProviderName, CredentialKey: envVar}
		if err := c.tokens.Register(owner, inst.contract.ProfileID, inst.contract.Fingerprint, inst.registration.AccessTokenRef, refresh); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) unregisterBindings(key instanceKey, inst instance) {
	for _, envVar := range credentialKeys(inst.contract) {
		c.tokens.Unregister(tokenregistry.Owner{Workspace: key.workspace, ProviderID: key.providerID, Provider: inst.target.ProviderName, CredentialKey: envVar}, inst.registration.AccessTokenRef)
	}
}

func credentialKeys(contract Contract) []string {
	if len(contract.EnvVars) > 0 {
		return contract.EnvVars
	}
	if contract.CredentialKey != "" {
		return []string{contract.CredentialKey}
	}
	return nil
}

type sharedOutput struct {
	sourceDigest string
	tokenDigest  string
	token        string
	expiresAt    time.Time
	refreshAt    time.Time
}

type instance struct {
	workspace            Workspace
	target               gateway.Target
	contract             Contract
	registration         Registration
	sourceDigest         string
	tokenDigest          string
	publishedTokenDigest string
	expiresAt            time.Time
	publishedExpiresAt   time.Time
	pendingPublish       bool
	retryAt              time.Time
	retryInterval        time.Duration
	retryPublication     bool
}

// Controller reconciles Gateway-discovered profile instances. Runtime state is
// deliberately process memory only; no token, assertion, PEM, or registration
// state is written to Bridge storage.
type Controller struct {
	registrations   map[registrationKey]Registration
	workspaces      []Workspace
	gateway         Gateway
	defaultSource   string
	wake            chan struct{}
	knownWorkspaces map[string]struct{}
	reader          Reader
	tokens          *tokenregistry.Registry
	logger          *slog.Logger
	observer        *observe.Observer
	minterFactory   func(Contract) (Minter, error)
	now             func() time.Time
	retryJitter     func(time.Duration) time.Duration

	workspaceLocksMu sync.Mutex
	workspaceLocks   map[string]*sync.Mutex
	outputLocksMu    sync.Mutex
	outputLocks      map[outputKey]*sync.Mutex
	stateMu          sync.Mutex
	instances        map[instanceKey]*instance
	sharedOutputs    map[outputKey]sharedOutput
}

func NewController(registrations []Registration, workspaces []Workspace, reader Reader, _ Writer, logger *slog.Logger, observer *observe.Observer) (*Controller, error) {
	return NewControllerWithRegistry(registrations, workspaces, reader, nil, logger, observer, tokenregistry.New())
}

func NewControllerWithRegistry(registrations []Registration, workspaces []Workspace, reader Reader, _ Writer, logger *slog.Logger, observer *observe.Observer, tokens *tokenregistry.Registry) (*Controller, error) {
	if reader == nil || tokens == nil {
		return nil, errors.New("private_key_jwt reader and token registry are required")
	}
	defaultSource := "vault"
	registry := make(map[registrationKey]Registration, len(registrations))
	for _, registration := range registrations {
		if registration.SourceMode == "" {
			registration.SourceMode = "vault"
		}
		if registration.SourceMode != "" && registration.SourceMode != "vault" {
			return nil, errors.New("private_key_jwt sources require workspace Vault Broker")
		}
		if registration.SourceMode == "vault" {
			defaultSource = registration.SourceMode
		}
		if registration.ProfileID == "" || registration.PrivateKeyRef == "" || registration.AccessTokenRef == "" || registration.TokenEndpoint == "" || registration.ClientID == "" || registration.CredentialKey == "" {
			return nil, errors.New("private_key_jwt registration is incomplete")
		}
		if registration.ID == "" {
			registration.ID = registration.ProfileID
		}
		if registration.AssertionTTL <= 0 {
			registration.AssertionTTL = DefaultAssertionTTL
		}
		if registration.RefreshBefore <= 0 {
			registration.RefreshBefore = defaultRefreshBefore
		}
		if registration.TokenTimeout <= 0 {
			registration.TokenTimeout = defaultTokenTimeout
		}
		key := registrationKey{profileID: registration.ProfileID, registrationID: registration.ID}
		if _, exists := registry[key]; exists {
			return nil, fmt.Errorf("private_key_jwt registration %q/%q is duplicated", registration.ProfileID, registration.ID)
		}
		registry[key] = registration
	}
	normalizedWorkspaces := make([]Workspace, len(workspaces))
	for i, workspace := range workspaces {
		if workspace.Name == "" || workspace.Gateway == nil || workspace.PollInterval <= 0 {
			return nil, errors.New("private_key_jwt workspace is incomplete")
		}
		normalizedWorkspaces[i] = workspace
	}
	return &Controller{
		registrations:   registry,
		workspaces:      normalizedWorkspaces,
		defaultSource:   defaultSource,
		knownWorkspaces: make(map[string]struct{}),
		reader:          reader,
		tokens:          tokens,
		logger:          logger,
		observer:        observer,
		minterFactory: func(contract Contract) (Minter, error) {
			return NewHTTPMinter(Config{
				TokenEndpoint:         contract.TokenEndpoint,
				ClientID:              contract.ClientID,
				Audience:              contract.Audience,
				AssertionAlgorithm:    contract.AssertionAlgorithm,
				CertificateThumbprint: contract.CertificateThumbprint,
				Scope:                 contract.Scope,
				AssertionTTL:          contract.AssertionTTL,
				TokenTimeout:          contract.TokenTimeout,
				InsecureSkipVerify:    contract.InsecureSkipVerify,
			}, nil)
		},
		wake:           make(chan struct{}, 1),
		now:            time.Now,
		retryJitter:    jitterRetry,
		workspaceLocks: make(map[string]*sync.Mutex),
		outputLocks:    make(map[outputKey]*sync.Mutex),
		instances:      make(map[instanceKey]*instance),
		sharedOutputs:  make(map[outputKey]sharedOutput),
	}, nil
}

// NewControllerWithGateway wires the production sidecar mode: one client-mTLS
// Gateway client performs all-workspaces discovery, while named workspace
// operations are selected from each discovered Provider instance.
func NewControllerWithGateway(client Gateway, reader Reader, defaultSource string, logger *slog.Logger, observer *observe.Observer, tokens *tokenregistry.Registry) (*Controller, error) {
	if defaultSource != "" && defaultSource != "vault" {
		return nil, errors.New("private_key_jwt sources require workspace Vault Broker")
	}
	if client == nil {
		return nil, errors.New("private_key_jwt Gateway client is required")
	}
	controller, err := NewControllerWithRegistry(nil, nil, reader, nil, logger, observer, tokens)
	if err != nil {
		return nil, err
	}
	controller.gateway = client
	if defaultSource == "vault" {
		controller.defaultSource = defaultSource
	}
	return controller, nil
}

// Run performs an immediate startup rescan, then bounded polling until ctx is
// canceled. A failed reconcile is retained as in-memory state and retried.
func (c *Controller) Run(ctx context.Context) {
	mode := "workspace"
	if c.gateway != nil {
		mode = "all_workspaces"
	}
	c.loggerOrDiscard().Info("private_key_jwt controller_started", "mode", mode, "workspace_count", len(c.workspaces), "provider_poll_interval_ms", defaultProviderPollInterval.Milliseconds(), "default_source", c.defaultSource)
	if c.gateway != nil {
		c.runAllWorkspaces(ctx)
		return
	}
	if len(c.workspaces) == 0 {
		c.loggerOrDiscard().Warn("private_key_jwt controller_no_workspaces")
		return
	}
	var workers sync.WaitGroup
	workers.Add(len(c.workspaces))
	for _, workspace := range c.workspaces {
		workspace := workspace
		go func() {
			defer workers.Done()
			c.runWorkspace(ctx, workspace)
		}()
	}
	<-ctx.Done()
	workers.Wait()
}

// One scheduler handles discovery, token deadlines and publication retries.
// Known deadlines can wake before the next internal discovery cadence. RPC
// timeouts and bounded retries remain best-effort, not a delivery guarantee.
func (c *Controller) runAllWorkspaces(ctx context.Context) {
	nextDiscovery := time.Time{}
	backoff := gatewayRetryMin
	for ctx.Err() == nil {
		if !c.now().Before(nextDiscovery) {
			err := c.reconcileAllWorkspaces(ctx)
			delay := defaultProviderPollInterval
			if err != nil {
				delay = max(100*time.Millisecond, c.retryJitter(backoff))
				if delay > gatewayRetryMax {
					delay = gatewayRetryMax
				}
				backoff *= 2
				if backoff > gatewayRetryMax {
					backoff = gatewayRetryMax
				}
				c.loggerOrDiscard().Warn("private_key_jwt gateway_reconcile_retry", "error_category", errorCategory(err), "retry_delay_ms", delay.Milliseconds())
				// Retain existing bindings on an incomplete discovery. Publication still
				// uses the Gateway's owner/driver/refresh-ownership preflight and CAS checks.
				c.refreshKnownInstances(ctx, "")
			} else {
				backoff = gatewayRetryMin
				c.loggerOrDiscard().Debug("private_key_jwt gateway_reconcile_succeeded")
			}
			nextDiscovery = c.now().Add(delay)
		} else {
			c.refreshKnownInstances(ctx, "")
		}
		if !c.waitForWork(ctx, c.nextWorkDelay(nextDiscovery, "")) {
			return
		}
	}
}

// nextWorkDelay evaluates replica-local deadlines after each batch. A lazy mint
// wakes the same scheduler so a token shorter than discovery is not missed.
func (c *Controller) nextWorkDelay(discovery time.Time, workspace string) time.Duration {
	now := c.now()
	next := discovery
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	for key, state := range c.instances {
		if workspace != "" && key.workspace != workspace {
			continue
		}
		due := now
		if !state.retryAt.IsZero() && now.Before(state.retryAt) {
			due = state.retryAt
		} else if shared, ok := c.sharedOutputs[identityKey(key.workspace, state.contract, state.registration)]; ok && shared.token != "" && shared.expiresAt.After(now) && !state.pendingPublish && state.tokenDigest == state.publishedTokenDigest && state.expiresAt.Equal(state.publishedExpiresAt) {
			due = shared.refreshAt
		}
		if due.Before(next) {
			next = due
		}
	}
	// Avoid a busy loop for sub-millisecond lifetimes or an already due deadline.
	return max(time.Millisecond, next.Sub(now))
}

func (c *Controller) waitForWork(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-c.wake:
		return true
	case <-timer.C:
		return true
	}
}

func (c *Controller) refreshKnownInstances(ctx context.Context, workspace string) {
	c.stateMu.Lock()
	snapshot := make(map[instanceKey]instance, len(c.instances))
	for key, state := range c.instances {
		if workspace == "" || key.workspace == workspace {
			snapshot[key] = *state
		}
	}
	c.stateMu.Unlock()
	for key, state := range snapshot {
		if ctx.Err() != nil {
			return
		}
		c.refreshInstance(ctx, key, &state)
	}
}

func (c *Controller) reconcileAllWorkspaces(ctx context.Context) error {
	start := c.now()
	providers, err := c.listProviders(ctx, c.gateway)
	if err != nil {
		c.event("reconcile_all_failed", "", "", "", "", "", err, time.Since(start))
		c.record("privatejwt_reconcile", "error", time.Since(start))
		return err
	}
	byWorkspace := make(map[string][]*datamodel.Provider)
	for _, provider := range providers {
		workspace := provider.GetMetadata().GetWorkspace()
		if workspace != "" {
			byWorkspace[workspace] = append(byWorkspace[workspace], provider)
		}
	}
	for workspace := range c.knownWorkspaces {
		if _, ok := byWorkspace[workspace]; !ok {
			byWorkspace[workspace] = nil
		}
	}
	for workspace, scopedProviders := range byWorkspace {
		c.knownWorkspaces[workspace] = struct{}{}
		c.reconcileWorkspaceProviders(ctx, Workspace{Name: workspace, Gateway: &scopedGateway{parent: c.gateway, workspace: workspace, providers: scopedProviders}}, scopedProviders)
	}
	c.record("privatejwt_reconcile", "success", time.Since(start))
	return nil
}

func (c *Controller) runWorkspace(ctx context.Context, workspace Workspace) {
	nextDiscovery := time.Time{}
	for ctx.Err() == nil {
		if !c.now().Before(nextDiscovery) {
			c.reconcileWorkspace(ctx, workspace)
			nextDiscovery = c.now().Add(workspace.PollInterval)
		} else {
			c.refreshKnownInstances(ctx, workspace.Name)
		}
		if !c.waitForWork(ctx, c.nextWorkDelay(nextDiscovery, workspace.Name)) {
			return
		}
	}
}

func (c *Controller) reconcileWorkspace(ctx context.Context, workspace Workspace) {
	providers, err := c.listProviders(ctx, workspace.Gateway)
	if err != nil {
		c.eventLevel(slog.LevelWarn, "gateway_reconcile_failed", workspace.Name, "", "", "", "", err, 0)
		return
	}
	c.reconcileWorkspaceProviders(ctx, workspace, providers)
}

func (c *Controller) reconcileWorkspaceProviders(ctx context.Context, workspace Workspace, providers []*datamodel.Provider) {
	lock := c.workspaceLock(workspace.Name)
	lock.Lock()
	defer lock.Unlock()
	start := c.now()
	contracts := make(map[string][]Contract)
	registrationContracts := make(map[registrationKey]string)
	conflicts := make(map[registrationKey]bool)
	unmanagedProfiles := 0
	type pendingInstance struct {
		key  instanceKey
		inst instance
	}
	var pending []pendingInstance
	for _, provider := range providers {
		metadata := provider.GetMetadata()
		if metadata == nil || metadata.GetId() == "" || metadata.GetWorkspace() != workspace.Name || provider.GetType() == "" {
			continue
		}
		_, ok := contracts[provider.GetType()]
		if !ok {
			profile, profileErr := workspace.Gateway.GetProviderProfile(ctx, workspace.Name, provider.GetType())
			if profileErr != nil {
				c.eventLevel(slog.LevelWarn, "profile_discovery_failed", workspace.Name, metadata.GetId(), metadata.GetName(), "", provider.GetType(), profileErr, 0)
				continue
			}
			parsed, rejected := ParseContracts(profile)
			for _, profileErr := range rejected {
				c.eventLevel(slog.LevelWarn, "profile_opt_in_invalid", workspace.Name, metadata.GetId(), metadata.GetName(), "", provider.GetType(), profileErr, 0)
			}
			if len(parsed) == 0 {
				if len(rejected) == 0 {
					unmanagedProfiles++
					c.loggerOrDiscard().Debug("private_key_jwt profile_unmanaged", "workspace", workspace.Name, "provider_id", metadata.GetId(), "profile_id", provider.GetType())
				}
				continue
			}
			if parsed[0].ProfileID != provider.GetType() {
				c.eventAttrs(slog.LevelWarn, "profile_opt_in_invalid", workspace.Name, metadata.GetId(), metadata.GetName(), "", provider.GetType(), errors.New("provider type does not match returned profile ID"), 0, slog.String("field", "profile_id"))
				continue
			}
			contracts[provider.GetType()] = parsed
			c.loggerOrDiscard().Info("private_key_jwt profile_discovered", "workspace", workspace.Name, "provider_id", metadata.GetId(), "profile_id", provider.GetType(), "managed_credentials", len(parsed))
		}
		for _, contract := range contracts[provider.GetType()] {
			registryKey := registrationKey{profileID: contract.ProfileID, registrationID: contract.CredentialName}
			registration := registrationFromContract(contract, c.defaultSource)
			if previous, ok := registrationContracts[registryKey]; ok && previous != contract.Fingerprint {
				conflicts[registryKey] = true
				c.removeRegistrationInstances(workspace.Name, registryKey)
				continue
			}
			registrationContracts[registryKey] = contract.Fingerprint
			if conflicts[registryKey] {
				continue
			}
			key := instanceKey{workspace: workspace.Name, providerID: metadata.GetId(), credentialKey: contract.CredentialName}
			pending = append(pending, pendingInstance{key: key, inst: instance{workspace: workspace, target: gateway.Target{
				Workspace: workspace.Name, ProviderID: metadata.GetId(), ProviderName: metadata.GetName(),
				ProviderType: provider.GetType(), CredentialKey: contract.CredentialKey,
			}, contract: contract, registration: registration}})
		}
	}
	desired := make(map[instanceKey]instance, len(pending))
	for _, item := range pending {
		desired[item.key] = item.inst
	}
	c.stateMu.Lock()
	removed := 0
	for key, current := range c.instances {
		if key.workspace != workspace.Name {
			continue
		}
		next, ok := desired[key]
		if !ok || bindingChanged(*current, next) {
			c.unregisterBindings(key, *current)
			delete(c.sharedOutputs, identityKey(key.workspace, current.contract, current.registration))
			delete(c.instances, key)
			removed++
			c.event("instance_removed", key.workspace, key.providerID, current.target.ProviderName, key.credentialKey, current.contract.ProfileID, nil, 0)
		}
	}
	newBindings := make(map[instanceKey]bool, len(pending))
	for _, item := range pending {
		current, exists := c.instances[item.key]
		newBindings[item.key] = !exists
		if !exists {
			installed := item.inst
			c.instances[item.key] = &installed
			c.event("instance_discovered", item.key.workspace, item.key.providerID, item.key.providerID, item.key.credentialKey, item.inst.contract.ProfileID, nil, 0)
			if item.inst.contract.InsecureSkipVerify {
				c.loggerOrDiscard().Warn("private_key_jwt token endpoint TLS verification is disabled", "profile_id", item.inst.contract.ProfileID, "credential_name", item.inst.contract.CredentialName, "risk", "man-in-the-middle")
			}
		} else {
			current.workspace = item.inst.workspace
			current.target = item.inst.target
		}
	}
	c.stateMu.Unlock()
	for _, item := range pending {
		c.stateMu.Lock()
		current := c.instances[item.key]
		var copy instance
		if current != nil {
			copy = *current
		}
		c.stateMu.Unlock()
		if current == nil {
			continue
		}
		if err := c.registerBindings(item.key, copy); err != nil {
			c.eventLevel(slog.LevelWarn, "credential_binding_failed", item.key.workspace, item.key.providerID, copy.target.ProviderName, item.key.credentialKey, copy.contract.ProfileID, err, 0)
		} else if newBindings[item.key] {
			c.event("credential_binding_ready", item.key.workspace, item.key.providerID, copy.target.ProviderName, item.key.credentialKey, copy.contract.ProfileID, nil, 0)
		}
	}
	for _, item := range pending {
		c.stateMu.Lock()
		current := c.instances[item.key]
		var copy instance
		if current != nil {
			copy = *current
		}
		c.stateMu.Unlock()
		if current == nil {
			continue
		}
		c.refreshInstance(ctx, item.key, &copy)
	}
	c.stateMu.Lock()
	active := 0
	for key := range c.instances {
		if key.workspace == workspace.Name {
			active++
		}
	}
	c.stateMu.Unlock()
	c.pruneSharedOutputs(workspace.Name)
	c.eventSummary(workspace.Name, len(providers), active, removed, time.Since(start))
	if unmanagedProfiles > 0 {
		c.loggerOrDiscard().Debug("private_key_jwt profile_unmanaged_summary", "workspace", workspace.Name, "count", unmanagedProfiles)
	}
	c.record("privatejwt_reconcile", "success", time.Since(start))
}

func publishGeneration(ctx context.Context, client Gateway, target gateway.Target, expiresAt time.Time) (gateway.Publication, error) {
	if detailed, ok := client.(interface {
		PublishGenerationResult(context.Context, gateway.Target, time.Time) (gateway.Publication, error)
	}); ok {
		return detailed.PublishGenerationResult(ctx, target, expiresAt)
	}
	return gateway.Publication{}, client.PublishGeneration(ctx, target, expiresAt)
}

func (c *Controller) listProviders(ctx context.Context, client Gateway) ([]*datamodel.Provider, error) {
	var all []*datamodel.Provider
	page := ""
	for {
		providers, next, err := client.ListProviders(ctx, page)
		if err != nil {
			return nil, err
		}
		all = append(all, providers...)
		if next == "" {
			return all, nil
		}
		page = next
	}
}

type scopedGateway struct {
	parent    Gateway
	workspace string
	providers []*datamodel.Provider
}

func (g *scopedGateway) ListProviders(_ context.Context, page string) ([]*datamodel.Provider, string, error) {
	start := 0
	if page != "" {
		if _, err := fmt.Sscanf(page, "%d", &start); err != nil || start < 0 {
			return nil, "", errors.New("invalid provider page token")
		}
	}
	if start >= len(g.providers) {
		return nil, "", nil
	}
	end := start + 100
	if end > len(g.providers) {
		end = len(g.providers)
	}
	next := ""
	if end < len(g.providers) {
		next = fmt.Sprintf("%d", end)
	}
	return g.providers[start:end], next, nil
}

func (g *scopedGateway) GetProviderProfile(ctx context.Context, workspace, profileID string) (*openshell.ProviderProfile, error) {
	if workspace != g.workspace {
		return nil, errors.New("provider workspace mismatch")
	}
	return g.parent.GetProviderProfile(ctx, workspace, profileID)
}

func (g *scopedGateway) Preflight(ctx context.Context, target gateway.Target) (*datamodel.Provider, error) {
	return g.parent.Preflight(ctx, target)
}

func (g *scopedGateway) PublishGeneration(ctx context.Context, target gateway.Target, expiresAt time.Time) error {
	_, err := g.PublishGenerationResult(ctx, target, expiresAt)
	return err
}

func (g *scopedGateway) PublishGenerationResult(ctx context.Context, target gateway.Target, expiresAt time.Time) (gateway.Publication, error) {
	if detailed, ok := g.parent.(interface {
		PublishGenerationResult(context.Context, gateway.Target, time.Time) (gateway.Publication, error)
	}); ok {
		return detailed.PublishGenerationResult(ctx, target, expiresAt)
	}
	return gateway.Publication{}, g.parent.PublishGeneration(ctx, target, expiresAt)
}

func (c *Controller) refreshInstance(ctx context.Context, key instanceKey, state *instance) {
	start := c.now()
	now := c.now()
	c.logTokenScan(ctx, key, now)
	if !state.retryAt.IsZero() && now.Before(state.retryAt) {
		return
	}
	if shared, ok := c.sharedOutputFor(identityKey(key.workspace, state.contract, state.registration)); ok &&
		shared.token != "" && shared.expiresAt.After(now) && now.Before(shared.refreshAt) &&
		!state.pendingPublish && state.tokenDigest == shared.tokenDigest && state.tokenDigest == state.publishedTokenDigest && state.expiresAt.Equal(shared.expiresAt) && state.expiresAt.Equal(state.publishedExpiresAt) {
		return
	}
	if _, err := c.ensureToken(ctx, key, true, "reconcile"); err != nil {
		c.scheduleRetry(key, state, false)
		c.eventAttrs(slog.LevelWarn, "token_refresh_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, err, time.Since(start), refreshRetryAttrs(*state, c.now(), err)...)
		c.record("privatejwt_exchange", "error", time.Since(start))
		return
	}
	c.stateMu.Lock()
	current := c.instances[key]
	if current != nil {
		*state = *current
	}
	c.stateMu.Unlock()
	if current == nil || (state.tokenDigest == state.publishedTokenDigest && state.expiresAt.Equal(state.publishedExpiresAt) && !state.pendingPublish) {
		return
	}
	c.publishGeneration(ctx, key, state, start)
}

// ensureToken fills the process-local binding without performing Gateway
// publication. Registry lookups use this callback as a singleflight refresh
// path when a sandbox resolves a cold, expired, or newly registered binding.
func (c *Controller) ensureToken(ctx context.Context, key instanceKey, proactive bool, trigger string) (tokenregistry.Value, error) {
	identity := c.instanceIdentity(key)
	if identity.reference == "" || identity.fingerprint == "" {
		return tokenregistry.Value{}, errors.New("private_key_jwt instance is no longer registered")
	}
	lock := c.outputLock(identity)
	lock.Lock()
	defer lock.Unlock()

	c.stateMu.Lock()
	current := c.instances[key]
	if current == nil || identityKey(key.workspace, current.contract, current.registration) != identity {
		c.stateMu.Unlock()
		return tokenregistry.Value{}, errors.New("private_key_jwt contract changed during refresh")
	}
	state := *current
	c.stateMu.Unlock()
	now := c.now()
	if shared, ok := c.sharedOutputFor(identity); ok && shared.token != "" && shared.expiresAt.After(now) &&
		(!proactive || now.Before(shared.refreshAt) || state.pendingPublish || state.publishedTokenDigest != shared.tokenDigest || !state.publishedExpiresAt.Equal(shared.expiresAt)) {
		c.eventAttrs(slog.LevelDebug, "token_memory_cache_hit", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, 0, append(exchangeAttrs(diagnosticSharedState(state, shared), trigger, now, nil), slog.String("token_action", "reused"), slog.Time("expires_at", shared.expiresAt), slog.Time("next_refresh_at", shared.refreshAt))...)
		c.applySharedToken(key, state.contract, state.registration, shared, false)
		return tokenregistry.Value{Token: shared.token, ExpiresAt: shared.expiresAt}, nil
	}

	// Only a cold/expired/due token reads a signing key. The reader always uses
	// strict fresh workspace Broker authorization, independently of request TTL.
	sourceStart := c.now()
	c.event("source_read_started", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, 0)
	privateKey, err := c.reader.Read(ctx, key.workspace, state.registration.SourceMode, state.registration.PrivateKeyRef)
	if err != nil {
		c.eventAttrs(slog.LevelWarn, "source_read_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, err, time.Since(sourceStart), sourceFailureAttrs(state.contract, state.registration, "source_read", err)...)
		return tokenregistry.Value{}, err
	}
	c.event("source_read_succeeded", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, time.Since(sourceStart))
	sourceDigest := digest(privateKey)
	if sourceDigest != state.sourceDigest && state.sourceDigest != "" {
		c.eventFingerprint("source_rotated", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, sourceDigest)
	}
	exchangeState := state
	if shared, ok := c.sharedOutputFor(identity); ok {
		exchangeState = diagnosticSharedState(state, shared)
	}
	exchangeStart := c.now()
	c.eventAttrs(slog.LevelInfo, "token_exchange_started", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, 0, exchangeAttrs(exchangeState, trigger, exchangeStart, nil)...)
	minter, err := c.minterFactory(state.contract)
	if err != nil {
		c.eventAttrs(slog.LevelWarn, "token_exchange_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, err, time.Since(exchangeStart), exchangeAttrs(exchangeState, trigger, exchangeStart, err)...)
		return tokenregistry.Value{}, err
	}
	if closer, ok := minter.(interface{ Close() }); ok {
		defer closer.Close()
	}
	token, err := minter.Mint(ctx, privateKey)
	if err != nil {
		c.eventAttrs(slog.LevelWarn, "token_exchange_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, err, time.Since(exchangeStart), exchangeAttrs(exchangeState, trigger, exchangeStart, err)...)
		return tokenregistry.Value{}, err
	}
	mintedAt := c.now()
	if token.AccessToken == "" || !token.ExpiresAt.After(mintedAt) {
		err := errors.New("private_key_jwt token is empty or expired")
		c.eventAttrs(slog.LevelWarn, "token_exchange_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, err, time.Since(exchangeStart), exchangeAttrs(exchangeState, trigger, exchangeStart, err)...)
		return tokenregistry.Value{}, err
	}
	c.stateMu.Lock()
	current = c.instances[key]
	if current == nil || identityKey(key.workspace, current.contract, current.registration) != identity {
		c.stateMu.Unlock()
		return tokenregistry.Value{}, errors.New("private_key_jwt contract changed during refresh")
	}
	c.stateMu.Unlock()
	newTokenDigest := digest(token.AccessToken)
	nextRefresh := token.ExpiresAt.Add(-state.registration.RefreshBefore)
	// A lead that covers the entire returned lifetime must not make a fresh
	// output immediately due again for a waiting sibling. Re-evaluate the
	// current shared deadline under outputLock rather than carrying a force
	// decision from the caller across a concurrent exchange.
	if !nextRefresh.After(mintedAt) {
		nextRefresh = mintedAt.Add(max(time.Nanosecond, token.ExpiresAt.Sub(mintedAt)/2))
	}
	c.eventAttrs(slog.LevelInfo, "token_exchange_succeeded", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, time.Since(exchangeStart), append(exchangeAttrs(exchangeState, trigger, exchangeStart, nil), slog.String("token_action", "refreshed"), slog.Time("expires_at", token.ExpiresAt), slog.Time("next_refresh_at", nextRefresh))...)
	shared := sharedOutput{sourceDigest: sourceDigest, tokenDigest: newTokenDigest, token: token.AccessToken, expiresAt: token.ExpiresAt, refreshAt: nextRefresh}
	c.setSharedOutput(identity, shared)
	c.applySharedToken(key, state.contract, state.registration, shared, true)
	return tokenregistry.Value{Token: token.AccessToken, ExpiresAt: token.ExpiresAt}, nil
}

func (c *Controller) applySharedToken(key instanceKey, contract Contract, registration Registration, shared sharedOutput, resetRetry bool) {
	c.tokens.SetForProfile(key.workspace, contract.ProfileID, contract.Fingerprint, registration.AccessTokenRef, shared.token, shared.expiresAt)
	now := c.now()
	identity := identityKey(key.workspace, contract, registration)
	c.stateMu.Lock()
	for instanceKey, current := range c.instances {
		if identityKey(instanceKey.workspace, current.contract, current.registration) == identity {
			current.sourceDigest = shared.sourceDigest
			current.tokenDigest = shared.tokenDigest
			current.expiresAt = shared.expiresAt
			current.pendingPublish = current.pendingPublish || current.tokenDigest != current.publishedTokenDigest || !current.expiresAt.Equal(current.publishedExpiresAt)
			// A fresh shared output resolves refresh failures, not an owner's
			// independent publication failure. Reuse resolves neither failure.
			if resetRetry && !current.retryPublication {
				current.retryAt = time.Time{}
				current.retryInterval = 0
			}
			if current.expiresAt.After(now) && current.retryAt.After(current.expiresAt) {
				current.retryAt = current.expiresAt
			}
		}
	}
	c.stateMu.Unlock()
	if resetRetry {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

func (c *Controller) removeRegistrationInstances(workspace string, registryKey registrationKey) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	for key, current := range c.instances {
		if key.workspace == workspace && current.contract.ProfileID == registryKey.profileID && current.contract.CredentialName == registryKey.registrationID {
			delete(c.instances, key)
			c.unregisterBindings(key, *current)
			c.event("instance_removed", key.workspace, key.providerID, current.target.ProviderName, current.contract.CredentialKey, registryKey.registrationID, nil, 0)
		}
	}
}

func (c *Controller) publishGeneration(ctx context.Context, key instanceKey, state *instance, start time.Time) {
	publishStart := c.now()
	c.eventAttrs(slog.LevelInfo, "gateway_generation_publish_started", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, 0, slog.String("trigger", "token_refresh"), slog.String("delivery_outcome", "started"), slog.String("supervisor_applied_state", "not_observed"))
	publication, err := publishGeneration(ctx, state.workspace.Gateway, state.target, state.expiresAt)
	if err != nil {
		c.scheduleRetry(key, state, true)
		name := "gateway_generation_publish_failed"
		if errors.Is(err, gateway.ErrNoDelivery) {
			name = "gateway_generation_publish_pending"
		}
		outcome := "failed"
		if errors.Is(err, gateway.ErrNoDelivery) {
			outcome = "pending"
		}
		c.eventAttrs(slog.LevelWarn, name, key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, err, time.Since(publishStart), slog.Int64("retry_delay_ms", max(0, state.retryAt.Sub(c.now()).Milliseconds())), slog.Time("retry_at", state.retryAt), slog.String("delivery_outcome", outcome), slog.String("supervisor_applied_state", "not_observed"))
		c.record("privatejwt_gateway_publish", "error", time.Since(publishStart))
		return
	}
	c.stateMu.Lock()
	if current := c.instances[key]; current != nil && !bindingChanged(*current, *state) {
		// Record only what this RPC actually delivered. A registry refresh may
		// have installed a newer output while the Gateway request was in flight.
		current.publishedTokenDigest = state.tokenDigest
		current.publishedExpiresAt = state.expiresAt
		current.pendingPublish = current.tokenDigest != current.publishedTokenDigest || !current.expiresAt.Equal(current.publishedExpiresAt)
		if !current.pendingPublish {
			current.retryAt = time.Time{}
			current.retryInterval = 0
			current.retryPublication = false
		}
	}
	c.stateMu.Unlock()
	c.eventAttrs(slog.LevelInfo, "gateway_generation_publish_succeeded", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.ProfileID, nil, time.Since(start), publicationAttrs(publication)...)
	c.record("privatejwt_gateway_publish", "success", time.Since(publishStart))
}

func (c *Controller) scheduleRetry(key instanceKey, state *instance, publication bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	current := c.instances[key]
	if current == nil || bindingChanged(*current, *state) {
		return
	}
	if current.tokenDigest != state.tokenDigest || !current.expiresAt.Equal(state.expiresAt) {
		// The failure belongs to an older output, not the current generation.
		if publication {
			current.pendingPublish = current.pendingPublish || current.tokenDigest != current.publishedTokenDigest || !current.expiresAt.Equal(current.publishedExpiresAt)
		}
		*state = *current
		return
	}
	if publication {
		current.pendingPublish = true
	}
	if current.retryInterval <= 0 || current.retryPublication != publication {
		current.retryInterval = time.Second
	} else {
		current.retryInterval *= 2
		if current.retryInterval > time.Minute {
			current.retryInterval = time.Minute
		}
	}
	jittered := c.retryJitter(current.retryInterval)
	if jittered < 100*time.Millisecond {
		jittered = 100 * time.Millisecond
	}
	if jittered > time.Minute+15*time.Second {
		jittered = time.Minute + 15*time.Second
	}
	now := c.now()
	current.retryPublication = publication
	current.retryAt = now.Add(jittered)
	if current.expiresAt.After(now) && current.retryAt.After(current.expiresAt) {
		current.retryAt = current.expiresAt
	}
	*state = *current
}

func (c *Controller) workspaceLock(workspace string) *sync.Mutex {
	c.workspaceLocksMu.Lock()
	defer c.workspaceLocksMu.Unlock()
	if lock := c.workspaceLocks[workspace]; lock != nil {
		return lock
	}
	lock := new(sync.Mutex)
	c.workspaceLocks[workspace] = lock
	return lock
}

func (c *Controller) outputLock(key outputKey) *sync.Mutex {
	c.outputLocksMu.Lock()
	defer c.outputLocksMu.Unlock()
	if lock := c.outputLocks[key]; lock != nil {
		return lock
	}
	lock := new(sync.Mutex)
	c.outputLocks[key] = lock
	return lock
}

func (c *Controller) instanceIdentity(key instanceKey) outputKey {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if current := c.instances[key]; current != nil {
		return identityKey(key.workspace, current.contract, current.registration)
	}
	return outputKey{}
}

func (c *Controller) sharedOutputFor(key outputKey) (sharedOutput, bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	shared, ok := c.sharedOutputs[key]
	return shared, ok
}

func (c *Controller) setSharedOutput(key outputKey, shared sharedOutput) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.sharedOutputs[key] = shared
}

func (c *Controller) pruneSharedOutputs(workspace string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	active := make(map[outputKey]struct{})
	for key, current := range c.instances {
		if key.workspace == workspace {
			active[identityKey(key.workspace, current.contract, current.registration)] = struct{}{}
		}
	}
	for key := range c.sharedOutputs {
		if key.workspace == workspace {
			if _, ok := active[key]; !ok {
				delete(c.sharedOutputs, key)
			}
		}
	}
}

func (c *Controller) record(operation, result string, elapsed time.Duration) {
	if c.observer != nil {
		c.observer.Record(operation, result, elapsed)
	}
}

func (c *Controller) event(name, workspace, providerID, providerName, credentialKey, registrationID string, err error, elapsed time.Duration) {
	c.eventLevel(slog.LevelInfo, name, workspace, providerID, providerName, credentialKey, registrationID, err, elapsed)
}

func (c *Controller) eventLevel(level slog.Level, name, workspace, providerID, providerName, credentialKey, registrationID string, err error, elapsed time.Duration) {
	if name == "profile_opt_in_invalid" {
		c.eventAttrs(level, name, workspace, providerID, providerName, credentialKey, registrationID, err, elapsed, slog.String("field", profileErrorField(err)))
		return
	}
	c.eventAttrs(level, name, workspace, providerID, providerName, credentialKey, registrationID, err, elapsed)
}

func (c *Controller) eventAttrs(level slog.Level, name, workspace, providerID, providerName, credentialKey, registrationID string, err error, elapsed time.Duration, extra ...slog.Attr) {
	sourceMode := c.sourceModeForRegistrationID(registrationID)
	for i, attr := range extra {
		if attr.Key == "source_mode" {
			sourceMode = attr.Value.String()
			extra = append(extra[:i], extra[i+1:]...)
			break
		}
	}
	attrs := []slog.Attr{
		slog.String("workspace", observe.SafeLabel(workspace)), slog.String("provider_id", observe.SafeLabel(providerID)),
		slog.String("provider_name", observe.SafeLabel(providerName)), slog.String("credential_key", observe.SafeLabel(credentialKey)),
		slog.String("profile_id", observe.SafeLabel(registrationID)), slog.String("source_mode", sourceMode),
		slog.Int64("duration_ms", elapsed.Milliseconds()),
	}
	if err != nil {
		attrs = append(attrs, errorAttrs(err)...)
	}
	attrs = append(attrs, extra...)
	c.loggerOrDiscard().LogAttrs(context.Background(), level, "private_key_jwt "+name, attrs...)
}

func (c *Controller) eventFingerprint(name, workspace, providerID, providerName, credentialKey, registrationID, _ string) {
	sourceMode := c.sourceModeForRegistrationID(registrationID)
	// Source/token digests are internal deduplication state only. They must not
	// cross into logs, metrics, Gateway fields, references, or persistence.
	c.loggerOrDiscard().Info("private_key_jwt "+name, "workspace", workspace, "provider_id", providerID, "provider_name", providerName, "credential_key", credentialKey, "registration_id", registrationID, "source_mode", sourceMode)
}

func (c *Controller) sourceModeForRegistrationID(registrationID string) string {
	sourceMode := "unknown"
	for key, registration := range c.registrations {
		if key.registrationID != registrationID {
			continue
		}
		if sourceMode != "unknown" && sourceMode != registration.SourceMode {
			return "ambiguous"
		}
		sourceMode = registration.SourceMode
	}
	return sourceMode
}

func (c *Controller) eventSummary(workspace string, discovered, active, removed int, elapsed time.Duration) {
	c.loggerOrDiscard().Info("private_key_jwt reconcile_summary", "workspace", workspace, "discovered", discovered, "active", active, "removed", removed, "duration_ms", elapsed.Milliseconds())
}

func (c *Controller) loggerOrDiscard() *slog.Logger {
	if c.logger == nil {
		return slog.New(slog.NewJSONHandler(nilWriter{}, nil))
	}
	return c.logger
}

func errorAttrs(err error) []slog.Attr {
	attrs := []slog.Attr{slog.String("error_category", errorCategory(err))}
	var endpointErr *TokenEndpointError
	if errors.As(err, &endpointErr) {
		if endpointErr.StatusCode != 0 {
			attrs = append(attrs, slog.Int("http_status", endpointErr.StatusCode))
		}
	}
	if code := status.Code(err); code != codes.OK && code != codes.Unknown {
		attrs = append(attrs, slog.String("rpc_code", code.String()))
	}
	return attrs
}

func profileErrorField(err error) string {
	if err == nil {
		return "unknown"
	}
	message := err.Error()
	for _, field := range []string{"refresh.strategy", "token_grant", "private_key_ref", "access_token_ref", "client_id", "refresh.token_url", "audience", "certificate_thumbprint", "assertion_algorithm", "source", "assertion_ttl", "refresh.refresh_before", "source_poll_interval", "token_timeout", "insecure_skip_verify", "env_vars", "credential name"} {
		if strings.Contains(message, field) {
			return field
		}
	}
	return "contract"
}

func safeMutationID(value string) string {
	if len(value) < 8 || len(value) > 128 {
		return ""
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return ""
		}
	}
	return value
}

type nilWriter struct{}

func (nilWriter) Write(p []byte) (int, error) { return len(p), nil }

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func jitterRetry(base time.Duration) time.Duration {
	if base <= 0 {
		return time.Second
	}
	spread := base / 4
	if spread <= 0 {
		return base
	}
	return base - spread + time.Duration(rand.Int64N(int64(2*spread+1)))
}

func errorCategory(err error) string {
	var endpointErr *TokenEndpointError
	if errors.As(err, &endpointErr) {
		return "token_http_" + endpointErr.Category
	}
	if errors.Is(err, gateway.ErrBinding) {
		return "binding"
	}
	if errors.Is(err, gateway.ErrNoDelivery) {
		return "no_delivery_receipt"
	}
	if errors.Is(err, gateway.ErrUncertain) {
		return "uncertain"
	}
	if errors.Is(err, gateway.ErrRefreshOwned) {
		return "refresh_owned"
	}
	if errors.Is(err, backend.ErrTLS) {
		return "source_tls"
	}
	if errors.Is(err, backend.ErrForbidden) {
		return "source_forbidden"
	}
	if errors.Is(err, backend.ErrNotFound) {
		return "source_not_found"
	}
	if errors.Is(err, backend.ErrUnauthenticated) {
		return "source_unauthenticated"
	}
	if errors.Is(err, backend.ErrTransient) || errors.Is(err, backend.ErrUnavailable) {
		return "source_unavailable"
	}
	if errors.Is(err, ErrKey) {
		return "invalid_key"
	}
	if errors.Is(err, ErrTokenEndpoint) {
		return "token_endpoint"
	}
	if code := status.Code(err); code != codes.OK && code != codes.Unknown {
		return code.String()
	}
	return "operation_failed"
}

func sourceFailureAttrs(contract Contract, registration Registration, stage string, err error) []slog.Attr {
	var ref backend.Reference
	if plain, _, parseErr := hcv.SplitPrivateKey(registration.PrivateKeyRef); parseErr == nil {
		ref, _ = hcv.ParseReference(plain)
	}
	if errors.Is(err, ErrKey) {
		stage = "key_parse"
	}
	mode := registration.SourceMode
	if mode != "vault" {
		mode = "unknown"
	}
	attrs := []slog.Attr{slog.String("stage", stage), slog.String("source_mode", mode), slog.String("credential_name", observe.SafeLabel(contract.CredentialName))}
	attrs = append(attrs, observe.ReferenceAttrs(ref, false)...)
	if stage == "source_read" {
		attrs = append(attrs, observe.ReadFailureAttrs(err)...)
	}
	return attrs
}

// exchangeAttrs snapshots existing state only; it never changes refresh decisions.
func exchangeAttrs(state instance, trigger string, now time.Time, err error) []slog.Attr {
	attrs := sourceFailureAttrs(state.contract, state.registration, "token_exchange", err)
	algorithm := state.contract.AssertionAlgorithm
	if algorithm == "" {
		algorithm = "RS256"
	}
	if algorithm != "RS256" && algorithm != "PS256" {
		algorithm = "unknown"
	}
	oldState := "missing"
	if state.tokenDigest != "" && !state.expiresAt.IsZero() {
		oldState = "expired"
		if state.expiresAt.After(now) {
			oldState = "valid"
		}
	}
	attrs = append(attrs, slog.String("assertion_algorithm", algorithm), slog.String("trigger", observe.SafeLabel(trigger)), slog.String("old_token_state", oldState))
	if !state.expiresAt.IsZero() {
		attrs = append(attrs, slog.Time("prior_expiry", state.expiresAt))
	}
	return attrs
}

func publicationAttrs(publication gateway.Publication) []slog.Attr {
	targets := make([]gateway.DeliveryTarget, 0, min(len(publication.Targets), gateway.MaxLoggedDeliveryTargets))
	for _, target := range publication.Targets {
		if len(targets) >= gateway.MaxLoggedDeliveryTargets {
			break
		}
		target.SandboxID = observe.SafeLabel(target.SandboxID)
		target.Sandbox = observe.SafeLabel(target.Sandbox)
		target.ReceiptID = observe.SafeLabel(target.ReceiptID)
		targets = append(targets, target)
	}
	outcome := "not_observed"
	if publication.MutationID != "" && publication.TargetReceiptCount > 0 {
		outcome = "accepted"
	}
	return []slog.Attr{slog.String("mutation_id", safeMutationID(publication.MutationID)), slog.Uint64("resource_version", publication.ResourceVersion), slog.Int("target_receipts", publication.TargetReceiptCount), slog.Any("delivery_targets", targets), slog.Int("targets_omitted", max(0, publication.TargetReceiptCount-len(targets))), slog.String("delivery_outcome", outcome), slog.Bool("supervisor_applied", false), slog.String("supervisor_applied_state", "not_observed")}
}

func diagnosticSharedState(state instance, shared sharedOutput) instance {
	state.tokenDigest = shared.tokenDigest
	state.expiresAt = shared.expiresAt
	return state
}
func refreshRetryAttrs(state instance, now time.Time, err error) []slog.Attr {
	attrs := exchangeAttrs(state, "reconcile", now, err)
	for i := range attrs {
		if attrs[i].Key == "stage" {
			attrs[i] = slog.String("stage", "refresh_retry")
		}
	}
	return append(attrs, slog.Time("retry_at", state.retryAt), slog.Int64("retry_delay_ms", max(0, state.retryAt.Sub(now).Milliseconds())))
}

// logTokenScan observes only this process. It neither resolves nor refreshes a binding.
func (c *Controller) logTokenScan(ctx context.Context, key instanceKey, now time.Time) {
	c.stateMu.Lock()
	current := c.instances[key]
	if current == nil {
		c.stateMu.Unlock()
		return
	}
	state := *current
	expiresAt := state.expiresAt
	present := state.tokenDigest != ""
	var nextRefresh time.Time
	if shared, ok := c.sharedOutputs[identityKey(key.workspace, state.contract, state.registration)]; ok {
		present = shared.token != ""
		expiresAt = shared.expiresAt
		nextRefresh = shared.refreshAt
	}
	c.stateMu.Unlock()
	tokenState := "missing"
	if present && !expiresAt.IsZero() {
		tokenState = "expired"
		if expiresAt.After(now) {
			tokenState = "valid"
		}
	}
	mode := state.registration.SourceMode
	if mode != "vault" {
		mode = "unknown"
	}
	attrs := []slog.Attr{
		slog.String("workspace", observe.SafeLabel(key.workspace)), slog.String("provider_id", observe.SafeLabel(key.providerID)), slog.String("provider_name", observe.SafeLabel(state.target.ProviderName)),
		slog.String("profile_id", observe.SafeLabel(state.contract.ProfileID)), slog.String("credential_name", observe.SafeLabel(state.contract.CredentialName)), slog.String("credential_key", observe.SafeLabel(state.contract.CredentialKey)),
		slog.String("source_mode", mode), slog.String("snapshot_scope", "replica_local"), slog.Time("scanned_at", now), slog.String("token_state", tokenState),
	}
	if present && !expiresAt.IsZero() {
		attrs = append(attrs, slog.Time("expires_at", expiresAt))
	}
	if present && !nextRefresh.IsZero() {
		attrs = append(attrs, slog.Time("next_refresh_at", nextRefresh))
	}
	c.loggerOrDiscard().LogAttrs(ctx, slog.LevelInfo, "private_key_jwt token_scan", attrs...)
}
