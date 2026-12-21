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
	ref, err := hcv.ParseReference(value)
	if err != nil {
		return backend.Reference{}, err
	}
	if workspace == "" || d.resolverFor(workspace) == nil {
		return backend.Reference{}, status.Error(codes.PermissionDenied, "workspace Broker identity required")
	}
	return ref, nil
}
