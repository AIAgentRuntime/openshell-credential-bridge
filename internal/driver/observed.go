package driver

import (
	"context"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// HCVObservation is an owner-bound local observation, NOT proof of a committed
// Gateway binding. References and storage identities never enter update RPCs.
type HCVObservation struct {
	Key             storage.Key
	Owner           storage.Owner
	ResourceVersion uint64
	Reference       string
}

// ResolvedHCV includes the digest of the transformed value returned to Gateway.
type ResolvedHCV struct {
	HCVObservation
	ValueDigest [32]byte
}

// HCVObserver callbacks must be nonblocking and must never call Gateway APIs.
type HCVObserver interface {
	ObserveHCV([]ResolvedHCV)
	InvalidateHCV(key storage.Key, throughVersion uint64)
}

func (d *Driver) invalidateHCV(key storage.Key, throughVersion uint64) {
	d.lifecycle.Lock()
	defer d.lifecycle.Unlock()
	d.lifecycleEpoch++
	if d.options.HCVObserver != nil {
		d.options.HCVObserver.InvalidateHCV(key, throughVersion)
	}
}

// ReadObservedHCV revalidates the exact local object and its owner/version before
// and after the read, then strictly reads through its Broker.
// Slow Vault reads never hold the lifecycle lock or serialize Store operations.
// It does not claim this object is Gateway's current hidden credential handle.
func (d *Driver) ReadObservedHCV(ctx context.Context, observation HCVObservation) (string, error) {
	if observation.Key.ObjectType != storage.TypeReference {
		return "", status.Error(codes.FailedPrecondition, "ordinary HCV observation required")
	}
	obj, err := d.get(ctx, observation.Key, observation.Owner)
	if err != nil {
		return "", err
	}
	if obj.ResourceVersion != observation.ResourceVersion || obj.Owner != observation.Owner {
		return "", status.Error(codes.Aborted, "HCV observation changed")
	}
	value, err := d.decode(obj)
	if err != nil {
		return "", err
	}
	if value != observation.Reference {
		return "", status.Error(codes.Aborted, "HCV observation changed")
	}
	if d.options.MemoryTokens != nil {
		owner := tokenregistry.Owner{Workspace: obj.Owner.Workspace, ProviderID: obj.Owner.ProviderID, Provider: obj.Owner.Provider, CredentialKey: obj.Owner.CredentialKey}
		if d.options.MemoryTokens.ProfileID(owner, value) != "" {
			return "", status.Error(codes.FailedPrecondition, "token output is not an ordinary HCV source")
		}
	}
	ref, err := d.authorizedReference(value, obj.Owner.Workspace)
	if err != nil {
		return "", err
	}
	values, err := d.resolverFor(obj.Owner.Workspace).Resolve(cache.FreshContext(ctx), []backend.Reference{ref.Reference})
	if err != nil {
		return "", rpcError(err)
	}
	if err := ctx.Err(); err != nil {
		return "", rpcError(err)
	}
	if len(values) != 1 {
		return "", status.Error(codes.Unavailable, "HCV read returned no value")
	}
	d.lifecycle.RLock()
	defer d.lifecycle.RUnlock()
	current, err := d.get(ctx, observation.Key, observation.Owner)
	if err != nil {
		return "", err
	}
	if current.ResourceVersion != observation.ResourceVersion || current.Owner != observation.Owner {
		return "", status.Error(codes.Aborted, "HCV observation changed during read")
	}
	return ref.transform.apply(values[0])
}
