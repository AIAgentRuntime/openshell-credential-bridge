// Package active reconciles committed HCV bindings without storage enumeration.
package active

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"strings"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/privatejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type pendingPublication struct {
	revision   uint64 // Original CAS revision; never advanced on retry.
	generation string
	digest     [32]byte
}

type Gateway interface {
	ListActiveBindings(context.Context, string, string, string) (*pb.ListActiveCredentialBindingsResponse, error)
	GetProvider(context.Context, string, string) (*model.Provider, error)
	GetProviderProfileAtScope(context.Context, string, string) (*pb.ProviderProfile, error)
	PublishActiveGeneration(context.Context, *pb.ActiveCredentialBinding, string) error
}
type ReferenceDriver interface {
	ActiveReference(context.Context, storage.Owner, *model.CredentialHandle) (string, error)
	ReadActiveReference(context.Context, storage.Owner, *model.CredentialHandle, string) (string, error)
}

type Controller struct {
	Gateway    Gateway
	Driver     ReferenceDriver
	Workspaces []string
	Interval   time.Duration
	Logger     *slog.Logger
	// Only successful publications seed this baseline, never ordinary cache reads.
	published   map[string][32]byte
	pending     map[string]pendingPublication
	unsupported bool // An unimplemented inventory API requires a Gateway upgrade and restart.
}

func (c *Controller) Run(ctx context.Context) {
	c.published = make(map[string][32]byte)
	c.pending = make(map[string]pendingPublication)
	c.Reconcile(ctx)
	if c.unsupported {
		return
	}
	tick := time.NewTicker(c.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.Reconcile(ctx)
			if c.unsupported {
				return
			}
		}
	}
}

// Reconcile never removes state based on absence from a cursor page. Each
// candidate is independently validated and a conflict waits for the next list.
func (c *Controller) Reconcile(ctx context.Context) {
	if c.unsupported {
		return
	}
	if c.published == nil {
		c.published = make(map[string][32]byte)
		c.pending = make(map[string]pendingPublication)
	}
	observed := make(map[string][32]byte)
	for _, workspace := range c.Workspaces {
		page := ""
		seen := map[string]bool{}
		var candidates []*pb.ActiveCredentialBinding
		complete := false
		for {
			result, err := c.Gateway.ListActiveBindings(ctx, workspace, driver.Name, page)
			if err != nil {
				if status.Code(err) == codes.Unimplemented {
					c.unsupported = true
					c.Logger.Warn("HCV background checks stopped: Gateway inventory API is unimplemented; upgrade Gateway and restart Bridge, or set broker.checkInterval=0s for request-only reads", "workspace", workspace, "code", codes.Unimplemented.String())
					return
				}
				c.Logger.Warn("active inventory unavailable", "workspace", workspace)
				break
			}
			candidates = append(candidates, result.GetBindings()...)
			if len(candidates) > 20000 {
				c.Logger.Warn("active inventory exceeds controller capacity", "workspace", workspace)
				break
			}
			page = result.GetNextPageToken()
			if page == "" {
				complete = true
				break
			}
			if seen[page] {
				break
			}
			seen[page] = true
		}
		// Fetch every metadata page before doing any Vault or mutation RPCs.
		// Incomplete/expired snapshots are discarded, never treated as removal.
		if !complete {
			continue
		}
		current := make(map[string]bool, len(candidates))
		valid := true
		for _, b := range candidates {
			if b.GetWorkspace() != workspace {
				valid = false
				break
			}
			current[bindingKey(b)] = true
		}
		if !valid {
			continue
		}
		// Only a complete scoped snapshot may retire publication bookkeeping.
		// This does not claim runtime revocation or infer removal from pages.
		for key := range c.published {
			if strings.HasPrefix(key, workspace+"/") && !current[key] {
				delete(c.published, key)
			}
		}
		for key := range c.pending {
			if strings.HasPrefix(key, workspace+"/") && !current[key] {
				delete(c.pending, key)
			}
		}
		c.Logger.Debug("active HCV inventory complete", "workspace", workspace, "bindings", len(candidates))
		for _, b := range candidates {
			if b.GetWorkspace() == workspace {
				c.reconcileBinding(ctx, b, observed)
			}
		}
	}
}

func (c *Controller) reconcileBinding(ctx context.Context, b *pb.ActiveCredentialBinding, observed map[string][32]byte) {
	if b.GetProviderId() == "" || b.GetProviderResourceVersion() == 0 || b.GetHandle() == nil {
		return
	}
	p, err := c.Gateway.GetProvider(ctx, b.GetWorkspace(), b.GetProvider())
	if err != nil || p.GetMetadata().GetId() != b.GetProviderId() || p.GetMetadata().GetName() != b.GetProvider() || p.GetMetadata().GetWorkspace() != b.GetWorkspace() || p.GetMetadata().GetResourceVersion() != b.GetProviderResourceVersion() {
		return
	}
	if p.GetProfileWorkspace() != "" && p.GetProfileWorkspace() != b.GetWorkspace() {
		return
	}
	profile, err := c.Gateway.GetProviderProfileAtScope(ctx, p.GetProfileWorkspace(), p.GetType())
	if err != nil {
		return
	}
	contracts, failures := privatejwt.ParseContracts(profile)
	if len(failures) != 0 {
		return
	}
	owner := storage.Owner{Workspace: b.GetWorkspace(), ProviderID: b.GetProviderId(), Provider: b.GetProvider(), CredentialKey: b.GetCredentialKey()}
	reference, err := c.Driver.ActiveReference(ctx, owner, b.GetHandle())
	if err != nil {
		return
	}
	// Contract exclusion is independent of registry population at cold start.
	for _, contract := range contracts {
		for _, key := range contract.EnvVars {
			if key == b.GetCredentialKey() {
				return
			}
		}
		if contract.AccessTokenRef == reference || contract.CredentialKey == b.GetCredentialKey() {
			return
		}
	}
	if _, err := driver.ParseReference(reference); err != nil {
		return
	}
	readKey := b.GetWorkspace() + "/" + reference
	digest, found := observed[readKey]
	if !found {
		value, err := c.Driver.ReadActiveReference(ctx, owner, b.GetHandle(), reference)
		if err != nil {
			c.Logger.Warn("active HCV read failed", "workspace", b.GetWorkspace(), "provider", b.GetProvider(), "code", status.Code(err).String())
			return
		}
		digest = sha256.Sum256([]byte(value))
		observed[readKey] = digest
		c.Logger.Debug("active HCV fresh read completed", "workspace", b.GetWorkspace(), "provider", b.GetProvider())
	}

	key := bindingKey(b)
	// Resolve pending intent before comparing the observed source with the
	// confirmed baseline. A source can return to A while B is still uncertain.
	if pending := c.pending[key]; pending.generation != "" {
		if p.GetConfig()["openshell.ai/credential-bridge.hcv_generation"] == pending.generation && b.GetProviderResourceVersion() > pending.revision {
			c.published[key] = pending.digest
			delete(c.pending, key)
		} else if pending.digest != digest || b.GetProviderResourceVersion() != pending.revision {
			// Never replay obsolete intent to find out whether it committed.
			// A fresh current-value CAS also fences a still-running old request:
			// either it wins this revision, or the next snapshot reconciles it.
			delete(c.pending, key)
			delete(c.published, key)
		}
	}
	if baseline, ok := c.published[key]; ok && baseline == digest {
		return
	}
	if c.pending[key].generation == "" {
		// Reconcile admits at most 20,000 bindings per complete workspace
		// snapshot and prunes this workspace before processing it. The union
		// of pending and published keys is therefore bounded by that snapshot;
		// other workspaces and overlapping entries must not consume its slots.
		c.pending[key] = pendingPublication{generation: "hcv:" + rand.Text(), revision: b.GetProviderResourceVersion(), digest: digest}
	}
	if err := c.Gateway.PublishActiveGeneration(ctx, b, c.pending[key].generation); err != nil {
		c.Logger.Warn("active HCV publication pending", "workspace", b.GetWorkspace(), "provider", b.GetProvider(), "code", status.Code(err).String())
		return
	}
	c.published[key] = c.pending[key].digest
	delete(c.pending, key)
	c.Logger.Info("active HCV generation accepted", "workspace", b.GetWorkspace(), "provider", b.GetProvider(), "supervisor_applied", false)
}

func bindingKey(b *pb.ActiveCredentialBinding) string {
	return b.GetWorkspace() + "/" + b.GetProviderId() + "/" + b.GetCredentialKey() + "/" + b.GetHandle().GetHandle()
}
