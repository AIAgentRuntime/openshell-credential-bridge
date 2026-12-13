package privatejwt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultRefreshBefore = 60 * time.Second
	defaultTokenTimeout  = 5 * time.Second
)

// Registration binds one reusable Bridge registration to Vault references.
// References are validated by config before construction and are never logged.
type Registration struct {
	ID             string
	SourceMode     string
	PrivateKeyRef  string
	AccessTokenRef string
}

// Gateway is the small discovery/publication surface used by the controller.
// gateway.Client is the production implementation; tests use generated fake
// OpenShell gRPC services behind this interface.
type Gateway interface {
	ListProviders(context.Context, string) ([]*datamodel.Provider, string, error)
	GetProviderProfile(context.Context, string) (*openshell.ProviderProfile, error)
	Preflight(context.Context, gateway.Target) (*datamodel.Provider, error)
	PublishReference(context.Context, gateway.Target, string, time.Time) error
}

// Reader resolves an authorized private-key reference for a workspace and source mode.
type Reader interface {
	Read(context.Context, string, string, string) (string, error)
}

// Writer patches one authorized output hcv field. Implementations must not
// retain value after returning.
type Writer interface {
	Write(context.Context, string, string, string) error
}

// Workspace contains a concrete Gateway client and no provider-instance state.
type Workspace struct {
	Name          string
	PollInterval  time.Duration
	RefreshBefore time.Duration
	Gateway       Gateway
}

type instanceKey struct {
	workspace     string
	providerID    string
	credentialKey string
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
}

// Controller reconciles Gateway-discovered profile instances. Runtime state is
// deliberately process memory only; no token, assertion, PEM, or registration
// state is written to Bridge storage.
type Controller struct {
	registrations map[string]Registration
	workspaces    []Workspace
	reader        Reader
	writer        Writer
	logger        *slog.Logger
	observer      *observe.Observer
	minterFactory func(Contract) (Minter, error)
	now           func() time.Time
	retryJitter   func(time.Duration) time.Duration

	reconcileMu sync.Mutex
	stateMu     sync.Mutex
	instances   map[instanceKey]*instance
}

func NewController(registrations []Registration, workspaces []Workspace, reader Reader, writer Writer, logger *slog.Logger, observer *observe.Observer) (*Controller, error) {
	if reader == nil || writer == nil {
		return nil, errors.New("private_key_jwt reader and writer are required")
	}
	registry := make(map[string]Registration, len(registrations))
	for _, registration := range registrations {
		if registration.ID == "" || (registration.SourceMode != "vault" && registration.SourceMode != "files") || registration.PrivateKeyRef == "" || registration.AccessTokenRef == "" {
			return nil, errors.New("private_key_jwt registration is incomplete")
		}
		if _, exists := registry[registration.ID]; exists {
			return nil, fmt.Errorf("private_key_jwt registration %q is duplicated", registration.ID)
		}
		registry[registration.ID] = registration
	}
	normalizedWorkspaces := make([]Workspace, len(workspaces))
	for i, workspace := range workspaces {
		if workspace.Name == "" || workspace.Gateway == nil || workspace.PollInterval <= 0 {
			return nil, errors.New("private_key_jwt workspace is incomplete")
		}
		if workspace.RefreshBefore <= 0 {
			workspace.RefreshBefore = defaultRefreshBefore
		}
		normalizedWorkspaces[i] = workspace
	}
	return &Controller{
		registrations: registry,
		workspaces:    normalizedWorkspaces,
		reader:        reader,
		writer:        writer,
		logger:        logger,
		observer:      observer,
		minterFactory: func(contract Contract) (Minter, error) {
			return NewHTTPMinter(Config{
				TokenEndpoint: contract.TokenEndpoint,
				ClientID:      contract.ClientID,
				Audience:      contract.Audience,
				Scope:         contract.Scope,
				AssertionTTL:  contract.AssertionTTL,
				TokenTimeout:  defaultTokenTimeout,
			}, nil)
		},
		now:         time.Now,
		retryJitter: jitterRetry,
		instances:   make(map[instanceKey]*instance),
	}, nil
}

// Run performs an immediate startup rescan, then bounded polling until ctx is
// canceled. A failed reconcile is retained as in-memory state and retried.
func (c *Controller) Run(ctx context.Context) {
	if len(c.workspaces) == 0 {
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

func (c *Controller) runWorkspace(ctx context.Context, workspace Workspace) {
	c.reconcileWorkspace(ctx, workspace)
	ticker := time.NewTicker(workspace.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.reconcileWorkspace(ctx, workspace)
		}
	}
}

func (c *Controller) reconcileWorkspace(ctx context.Context, workspace Workspace) {
	start := c.now()
	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()
	providers, err := c.listProviders(ctx, workspace.Gateway)
	if err != nil {
		c.event("reconcile_failed", workspace.Name, "", "", "", "", err, time.Since(start))
		c.record("privatejwt_reconcile", "error", time.Since(start))
		return
	}
	seen := make(map[instanceKey]struct{})
	contracts := make(map[string]Contract)
	registrationContracts := make(map[string]string)
	conflicts := make(map[string]bool)
	for _, provider := range providers {
		metadata := provider.GetMetadata()
		if metadata == nil || metadata.GetId() == "" || metadata.GetWorkspace() != workspace.Name || provider.GetType() == "" {
			continue
		}
		contract, ok := contracts[provider.GetType()]
		if !ok {
			profile, profileErr := workspace.Gateway.GetProviderProfile(ctx, provider.GetType())
			if profileErr != nil {
				c.event("profile_rejected", workspace.Name, metadata.GetId(), metadata.GetName(), "", provider.GetType(), profileErr, 0)
				continue
			}
			contract, profileErr = ParseContract(profile)
			if profileErr != nil {
				c.event("profile_rejected", workspace.Name, metadata.GetId(), metadata.GetName(), "", provider.GetType(), profileErr, 0)
				continue
			}
			contracts[provider.GetType()] = contract
		}
		registration, ok := c.registrations[contract.RegistrationID]
		if !ok {
			c.event("registration_unknown", workspace.Name, metadata.GetId(), metadata.GetName(), contract.CredentialKey, contract.RegistrationID, nil, 0)
			continue
		}
		if previous, ok := registrationContracts[contract.RegistrationID]; ok && previous != contract.Fingerprint {
			conflicts[contract.RegistrationID] = true
			c.removeRegistrationInstances(workspace.Name, contract.RegistrationID)
			continue
		}
		registrationContracts[contract.RegistrationID] = contract.Fingerprint
		if conflicts[contract.RegistrationID] {
			continue
		}
		key := instanceKey{workspace: workspace.Name, providerID: metadata.GetId(), credentialKey: contract.CredentialKey}
		seen[key] = struct{}{}
		c.reconcileInstance(ctx, key, instance{workspace: workspace, target: gateway.Target{
			Workspace: workspace.Name, ProviderID: metadata.GetId(), ProviderName: metadata.GetName(),
			ProviderType: provider.GetType(), CredentialKey: contract.CredentialKey,
		}, contract: contract, registration: registration})
	}
	c.stateMu.Lock()
	removed := 0
	for key, current := range c.instances {
		if key.workspace == workspace.Name {
			if _, ok := seen[key]; !ok {
				delete(c.instances, key)
				removed++
				c.event("instance_removed", key.workspace, key.providerID, current.target.ProviderName, key.credentialKey, current.contract.RegistrationID, nil, 0)
			}
		}
	}
	active := 0
	for key := range c.instances {
		if key.workspace == workspace.Name {
			active++
		}
	}
	c.stateMu.Unlock()
	c.eventSummary(workspace.Name, len(providers), active, removed, time.Since(start))
	c.record("privatejwt_reconcile", "success", time.Since(start))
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

func (c *Controller) reconcileInstance(ctx context.Context, key instanceKey, discovered instance) {
	c.stateMu.Lock()
	current, exists := c.instances[key]
	if !exists {
		current = &discovered
		c.instances[key] = current
		c.event("instance_discovered", key.workspace, key.providerID, key.providerID, key.credentialKey, discovered.contract.RegistrationID, nil, 0)
	} else {
		current.workspace = discovered.workspace
		current.target = discovered.target
		current.contract = discovered.contract
		current.registration = discovered.registration
	}
	copy := *current
	c.stateMu.Unlock()
	c.refreshInstance(ctx, key, &copy)
}

func (c *Controller) refreshInstance(ctx context.Context, key instanceKey, state *instance) {
	start := c.now()
	if !state.retryAt.IsZero() && c.now().Before(state.retryAt) {
		return
	}
	privateKey, err := c.reader.Read(ctx, key.workspace, state.registration.SourceMode, state.registration.PrivateKeyRef)
	if err != nil {
		c.scheduleRetry(key, state)
		c.event("source_read_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, err, time.Since(start))
		c.record("privatejwt_exchange", "error", time.Since(start))
		return
	}
	sourceDigest := digest(privateKey)
	sourceChanged := sourceDigest != state.sourceDigest
	if sourceChanged && state.sourceDigest != "" {
		c.eventFingerprint("source_change_detected", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, sourceDigest)
	}
	now := c.now()
	needsRefresh := state.tokenDigest == "" || state.expiresAt.IsZero() || !now.Add(state.workspace.RefreshBefore).Before(state.expiresAt) || sourceChanged
	if !needsRefresh && !state.pendingPublish {
		return
	}
	if !needsRefresh && state.pendingPublish {
		c.publishReference(ctx, key, state, start)
		return
	}
	minter, err := c.minterFactory(state.contract)
	if err != nil {
		c.scheduleRetry(key, state)
		c.event("token_refresh_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, err, time.Since(start))
		return
	}
	c.event("token_refresh_started", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, nil, 0)
	token, err := minter.Mint(ctx, privateKey)
	privateKey = ""
	if err != nil {
		c.scheduleRetry(key, state)
		c.event("token_refresh_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, err, time.Since(start))
		c.record("privatejwt_exchange", "error", time.Since(start))
		return
	}
	newTokenDigest := digest(token.AccessToken)
	c.eventFingerprint("token_refresh_succeeded", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, newTokenDigest)
	if newTokenDigest != state.tokenDigest {
		writeStart := c.now()
		if err := c.writer.Write(ctx, key.workspace, state.registration.AccessTokenRef, token.AccessToken); err != nil {
			c.scheduleRetry(key, state)
			c.event("vault_write_failed", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, err, time.Since(writeStart))
			c.record("privatejwt_vault_write", "error", time.Since(writeStart))
			return
		}
		c.event("vault_write_succeeded", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, nil, time.Since(writeStart))
		c.record("privatejwt_vault_write", "success", time.Since(writeStart))
	}
	state.sourceDigest = sourceDigest
	state.tokenDigest = newTokenDigest
	state.expiresAt = token.ExpiresAt
	state.pendingPublish = true
	state.retryAt = time.Time{}
	state.retryInterval = 0
	c.storeState(key, state)
	c.publishReference(ctx, key, state, start)
}

func (c *Controller) removeRegistrationInstances(workspace, registrationID string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	for key, current := range c.instances {
		if key.workspace == workspace && current.contract.RegistrationID == registrationID {
			delete(c.instances, key)
			c.event("instance_removed", key.workspace, key.providerID, current.target.ProviderName, key.credentialKey, registrationID, nil, 0)
		}
	}
}

func (c *Controller) publishReference(ctx context.Context, key instanceKey, state *instance, start time.Time) {
	publishStart := c.now()
	c.event("gateway_push_started", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, nil, 0)
	if err := state.workspace.Gateway.PublishReference(ctx, state.target, state.registration.AccessTokenRef, state.expiresAt); err != nil {
		state.pendingPublish = true
		c.scheduleRetry(key, state)
		name := "gateway_push_failed"
		if errors.Is(err, gateway.ErrNoDelivery) {
			name = "gateway_push_pending_no_receipt"
		}
		c.event(name, key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, err, time.Since(publishStart))
		c.record("privatejwt_gateway_publish", "error", time.Since(publishStart))
		return
	}
	state.pendingPublish = false
	state.publishedTokenDigest = state.tokenDigest
	state.publishedExpiresAt = state.expiresAt
	state.retryAt = time.Time{}
	state.retryInterval = 0
	c.storeState(key, state)
	c.event("gateway_push_succeeded", key.workspace, key.providerID, state.target.ProviderName, key.credentialKey, state.contract.RegistrationID, nil, time.Since(start))
	c.record("privatejwt_gateway_publish", "success", time.Since(publishStart))
}

func (c *Controller) scheduleRetry(key instanceKey, state *instance) {
	if state.retryInterval <= 0 {
		state.retryInterval = time.Second
	} else {
		state.retryInterval *= 2
		if state.retryInterval > time.Minute {
			state.retryInterval = time.Minute
		}
	}
	jittered := c.retryJitter(state.retryInterval)
	if jittered < 100*time.Millisecond {
		jittered = 100 * time.Millisecond
	}
	if jittered > time.Minute+15*time.Second {
		jittered = time.Minute + 15*time.Second
	}
	state.retryAt = c.now().Add(jittered)
	c.storeState(key, state)
}

func (c *Controller) storeState(key instanceKey, state *instance) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if current := c.instances[key]; current != nil {
		current.sourceDigest = state.sourceDigest
		current.tokenDigest = state.tokenDigest
		current.publishedTokenDigest = state.publishedTokenDigest
		current.expiresAt = state.expiresAt
		current.publishedExpiresAt = state.publishedExpiresAt
		current.pendingPublish = state.pendingPublish
		current.retryAt = state.retryAt
		current.retryInterval = state.retryInterval
	}
}

func (c *Controller) record(operation, result string, elapsed time.Duration) {
	if c.observer != nil {
		c.observer.Record(operation, result, elapsed)
	}
}

func (c *Controller) event(name, workspace, providerID, providerName, credentialKey, registrationID string, err error, elapsed time.Duration) {
	sourceMode := "unknown"
	if registration, ok := c.registrations[registrationID]; ok {
		sourceMode = registration.SourceMode
	}
	attrs := []slog.Attr{
		slog.String("workspace", workspace), slog.String("provider_id", providerID),
		slog.String("provider_name", providerName), slog.String("credential_key", credentialKey),
		slog.String("registration_id", registrationID), slog.String("source_mode", sourceMode),
		slog.Int64("duration_ms", elapsed.Milliseconds()),
	}
	if err != nil {
		attrs = append(attrs, slog.String("error_category", errorCategory(err)))
	}
	c.loggerOrDiscard().LogAttrs(context.Background(), slog.LevelInfo, "private_key_jwt "+name, attrs...)
}

func (c *Controller) eventFingerprint(name, workspace, providerID, providerName, credentialKey, registrationID, _ string) {
	sourceMode := "unknown"
	if registration, ok := c.registrations[registrationID]; ok {
		sourceMode = registration.SourceMode
	}
	// Source/token digests are internal deduplication state only. They must not
	// cross into logs, metrics, Gateway fields, references, or persistence.
	c.loggerOrDiscard().Info("private_key_jwt "+name, "workspace", workspace, "provider_id", providerID, "provider_name", providerName, "credential_key", credentialKey, "registration_id", registrationID, "source_mode", sourceMode)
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
