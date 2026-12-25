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

// Keep invalidation versions only while a Resolve could return an older read.
// Registration precedes the first storage read. Publication and invalidation
// share a lock so a completed invalidation cannot be undone by a late callback.
type resolvingHandle struct {
	readers            int
	invalidatedThrough uint64
}

func (d *Driver) trackResolves(keys []storage.Key) {
	d.lifecycle.Lock()
	defer d.lifecycle.Unlock()
	if d.resolving == nil {
		d.resolving = make(map[storage.Key]*resolvingHandle)
	}
	for _, key := range keys {
		if d.resolving[key] == nil {
			d.resolving[key] = &resolvingHandle{}
		}
		d.resolving[key].readers++
	}
}

func (d *Driver) releaseResolves(keys []storage.Key) {
	d.lifecycle.Lock()
	defer d.lifecycle.Unlock()
	for _, key := range keys {
		h := d.resolving[key]
		h.readers--
		if h.readers == 0 {
			delete(d.resolving, key)
		}
	}
}

func (d *Driver) observeCurrent(observations []ResolvedHCV) {
	d.lifecycle.Lock()
	defer d.lifecycle.Unlock()
	current := observations[:0]
	for _, o := range observations {
		if o.ResourceVersion > d.resolving[o.Key].invalidatedThrough {
			current = append(current, o)
		}
	}
	if len(current) > 0 {
		d.options.HCVObserver.ObserveHCV(current)
	}
}

func (d *Driver) invalidateHCV(key storage.Key, throughVersion uint64) {
	d.lifecycle.Lock()
	defer d.lifecycle.Unlock()
	if h := d.resolving[key]; h != nil {
		h.invalidatedThrough = max(h.invalidatedThrough, throughVersion)
	}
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
	current, err := d.get(ctx, observation.Key, observation.Owner)
	if err != nil {
		return "", err
	}
	if current.ResourceVersion != observation.ResourceVersion || current.Owner != observation.Owner {
		return "", status.Error(codes.Aborted, "HCV observation changed during read")
	}
	return ref.transform.apply(values[0])
}
