package driver

import (
	"strings"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const kvDataRoute = "data/"

// ParseReference accepts a Vault KV v2 data path and returns its logical path
// for the SDK, which adds the data segment itself. The first /data/ separates
// the potentially multi-segment mount from the logical path.
func ParseReference(value string) (backend.Reference, error) {
	invalid := status.Error(codes.InvalidArgument, "expected hcv:<mount>/data/<logical-path>#<key>")
	if len(value) > 4096 || !strings.HasPrefix(value, "hcv:") || strings.Count(value, "#") != 1 {
		return backend.Reference{}, invalid
	}
	location, key, _ := strings.Cut(strings.TrimPrefix(value, "hcv:"), "#")
	mount, path, ok := strings.Cut(location, "/"+kvDataRoute)
	if !ok || !segment(key) {
		return backend.Reference{}, invalid
	}
	for part := range strings.SplitSeq(mount, "/") {
		if !segment(part) {
			return backend.Reference{}, invalid
		}
	}
	for part := range strings.SplitSeq(path, "/") {
		if !segment(part) {
			return backend.Reference{}, invalid
		}
	}
	return backend.Reference{Mount: mount, Path: path, Key: key}, nil
}

func referenceRune(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

func segment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range []byte(s) {
		if !referenceRune(c) {
			return false
		}
	}
	return true
}

func (d *Driver) authorizedReference(value, workspace string) (backend.Reference, error) {
	ref, err := ParseReference(value)
	if err != nil {
		return backend.Reference{}, err
	}
	if !prefixAllowed(d.options.AllowedPrefixes, ref) {
		return backend.Reference{}, status.Error(codes.PermissionDenied, "Vault reference is outside allowed prefixes")
	}
	// An onboarded workspace is additionally confined to its own tenant
	// prefixes; everything else stays governed by the process-wide list.
	if d.options.WorkspacePrefixes != nil {
		if scopes, constrained := d.options.WorkspacePrefixes(workspace); constrained && !prefixAllowed(scopes, ref) {
			return backend.Reference{}, status.Error(codes.PermissionDenied, "Vault reference is outside the workspace's onboarded prefixes")
		}
	}
	return ref, nil
}

func prefixAllowed(scopes []backend.Prefix, ref backend.Reference) bool {
	for _, scope := range scopes {
		if scope.Mount == ref.Mount && (scope.Prefix == "" || scope.Prefix == "*" || scope.Prefix == ref.Path ||
			strings.HasSuffix(scope.Prefix, "/") && strings.HasPrefix(ref.Path, scope.Prefix)) {
			return true
		}
	}
	return false
}
