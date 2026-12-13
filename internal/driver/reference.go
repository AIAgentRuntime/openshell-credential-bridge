package driver

import (
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/hcv"
)

const kvDataRoute = "data/"

// ParseReference preserves the driver package API while the shared hcv parser
// lives in a dependency-neutral package so config validation cannot form a
// driver<->config import cycle.
func ParseReference(value string) (backend.Reference, error) {
	return hcv.ParseReference(value)
}

// AuthorizeReference preserves the driver package API and applies the same
// process-wide and workspace-specific checks used by ResolveCredentials.
func AuthorizeReference(value, workspace string, allowed []backend.Prefix, workspacePrefixes func(string) ([]backend.Prefix, bool)) (backend.Reference, error) {
	return hcv.AuthorizeReference(value, workspace, allowed, workspacePrefixes)
}

func (d *Driver) authorizedReference(value, workspace string) (backend.Reference, error) {
	return AuthorizeReference(value, workspace, d.options.AllowedPrefixes, d.options.WorkspacePrefixes)
}
