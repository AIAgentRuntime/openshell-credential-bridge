package driver

import (
	"context"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ActiveReference authenticates an exact committed handle and stored owner.
// It never enumerates storage or resolves a value. The caller must separately
// exclude profile-owned synthetic outputs before using the returned locator.
func (d *Driver) ActiveReference(ctx context.Context, owner storage.Owner, handle *model.CredentialHandle) (string, error) {
	key, err := d.parseHandle(handle, owner)
	if err != nil {
		return "", err
	}
	if key.ObjectType != storage.TypeReference {
		return "", status.Error(codes.FailedPrecondition, "not an HCV reference")
	}
	obj, err := d.get(ctx, key, owner)
	if err != nil {
		return "", err
	}
	value, err := d.decode(obj)
	if err != nil {
		return "", err
	}
	if _, err = d.authorizedReference(value, owner.Workspace); err != nil {
		return "", err
	}
	return value, nil
}

// ReadActiveReference never enters the runtime memory-token dispatcher. The
// expected locator must match the exact authenticated stored reference again.
func (d *Driver) ReadActiveReference(ctx context.Context, owner storage.Owner, handle *model.CredentialHandle, expected string) (string, error) {
	reference, err := d.ActiveReference(ctx, owner, handle)
	if err != nil {
		return "", err
	}
	if reference != expected {
		return "", status.Error(codes.Aborted, "active reference changed")
	}
	tokenOwner := tokenregistry.Owner{Workspace: owner.Workspace, ProviderID: owner.ProviderID, Provider: owner.Provider, CredentialKey: owner.CredentialKey}
	memoryOwned := func() bool {
		return d.options.MemoryTokens != nil && d.options.MemoryTokens.ProfileID(tokenOwner, reference) != ""
	}
	if memoryOwned() {
		return "", status.Error(codes.FailedPrecondition, "memory output is not an ordinary HCV input")
	}
	// Only trusted policy-only Broker identities replace the legacy prefix gate.
	plain, transform, err := splitTransform(reference)
	if err != nil {
		return "", err
	}
	var ref backend.Reference
	if d.options.PolicyOnlyBroker {
		if d.options.AuthorizeField == nil {
			return "", status.Error(codes.PermissionDenied, "active Broker authorization unavailable")
		}
		ref, err = d.authorizeField(plain, owner.Workspace)
	} else {
		ref, err = AuthorizeReference(plain, owner.Workspace, d.options.AllowedPrefixes, d.options.WorkspacePrefixes)
	}
	if err != nil {
		return "", err
	}
	selected := d.resolverFor(owner.Workspace)
	if selected == nil {
		return "", status.Error(codes.PermissionDenied, "active HCV workspace unavailable")
	}
	values, err := selected.Resolve(cache.FreshContext(ctx), []backend.Reference{ref})
	if err != nil {
		return "", rpcError(err)
	}
	if memoryOwned() {
		selected.Forget(ref)
		return "", status.Error(codes.FailedPrecondition, "binding became a memory output")
	}
	if len(values) != 1 {
		return "", status.Error(codes.Unavailable, "active HCV read incomplete")
	}
	return transform.apply(values[0])
}

// AuthorizeActiveReference preserves provider field transforms while checking
// the exact underlying locator with the established strict prefix policy.
func AuthorizeActiveReference(value, workspace string, allowed []backend.Prefix, workspacePrefixes func(string) ([]backend.Prefix, bool)) (backend.Reference, error) {
	plain, _, err := splitTransform(value)
	if err != nil {
		return backend.Reference{}, err
	}
	return AuthorizeReference(plain, workspace, allowed, workspacePrefixes)
}
