package driver

import (
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const kvDataRoute = "data/"

// ParseReference preserves the driver package API while the shared hcv parser
// lives in a dependency-neutral package so config validation cannot form a
// driver<->config import cycle.
func ParseReference(value string) (backend.Reference, error) {
	plain, _, err := splitTransform(value)
	if err != nil {
		return backend.Reference{}, err
	}
	return hcv.ParseReference(plain)
}

// AuthorizeReference preserves the driver package API and applies the same
// process-wide and workspace-specific checks used by ResolveCredentials.
func AuthorizeReference(value, workspace string, allowed []backend.Prefix, workspacePrefixes func(string) ([]backend.Prefix, bool)) (backend.Reference, error) {
	return hcv.AuthorizeReference(value, workspace, allowed, workspacePrefixes)
}

type credentialReference struct {
	backend.Reference
	transform fieldTransform
}

func (d *Driver) authorizedReference(value, workspace string) (credentialReference, error) {
	plain, transform, err := splitTransform(value)
	if err != nil {
		return credentialReference{}, err
	}
	ref, err := d.authorizeField(plain, workspace)
	return credentialReference{Reference: ref, transform: transform}, err
}

func (d *Driver) authorizeField(value, workspace string) (backend.Reference, error) {
	// Broker access is tied to a workspace identity, never a directory name.
	if d.options.AuthorizeField == nil {
		return AuthorizeReference(value, workspace, d.options.AllowedPrefixes, d.options.WorkspacePrefixes)
	}
	ref, err := hcv.ParseReference(value)
	if err != nil {
		return backend.Reference{}, err
	}
	if d.options.Resolvers == nil || workspace == "" || d.options.Resolvers(workspace) == nil || !d.options.AuthorizeField(workspace, ref) {
		return backend.Reference{}, status.Error(codes.PermissionDenied, "workspace or credential is not authorized")
	}
	return ref, nil
}
