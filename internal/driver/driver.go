// Package driver implements the pinned OpenShell credential-driver protocol.
package driver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"unicode"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	ext "github.com/AIAgentRuntime/openshell-credential-bridge/gen/extension/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const contract = "openshell.credentials.contract"

// Version is injected from VERSION by release builds; direct go builds are dev.
var Version = "dev"

const maxBatch = 256

const Name = "credential-bridge"

type Resolver interface {
	Resolve(context.Context, []backend.Reference) ([]string, error)
	Forget(backend.Reference)
}

type Options struct {
	// PolicyOnlyBroker delegates Vault path authority to an explicitly selected
	// workspace identity. Active reads still require AuthorizeField + Resolvers.
	PolicyOnlyBroker bool
	AuthorizeField   func(string, backend.Reference) bool
	Logger           *slog.Logger
	AllowedPrefixes  []backend.Prefix
	AllowManaged     bool
	// Resolvers gives a workspace its own Vault identity and cache. A workspace
	// it does not recognize uses the default resolver passed to New.
	//
	// Optional and consulted per call, so a late registrant (an API-onboarded
	// tenant) takes effect without rebuilding the driver. The lookup must be
	// safe for concurrent use; returning nil means "use the default".
	Resolvers func(workspace string) Resolver
	// WorkspacePrefixes narrows reference authorization per workspace, e.g.
	// to the prefixes derived from that workspace's onboarded tenant
	// mappings. When it returns false the workspace is unconstrained beyond
	// AllowedPrefixes.
	WorkspacePrefixes func(workspace string) ([]backend.Prefix, bool)
	// MemoryTokens contains only explicitly registered private_key_jwt bindings.
	// Ordinary references continue through the configured resolver.
	MemoryTokens *tokenregistry.Registry
}

type Driver struct {
	pb.UnimplementedCredentialDriverServer
	resolver Resolver
	store    storage.ObjectStore
	codec    *crypto.Codec
	options  Options
}

func New(resolver Resolver, store storage.ObjectStore, codec *crypto.Codec, options Options) *Driver {
	return &Driver{resolver: resolver, store: store, codec: codec, options: options}
}

// resolverFor selects the identity a workspace resolves under. Each identity
// owns a separate cache, so one workspace never reads another's cached value.
func (d *Driver) resolverFor(workspace string) Resolver {
	if d.options.Resolvers != nil {
		if r := d.options.Resolvers(workspace); r != nil {
			return r
		}
	}
	return d.resolver
}

func (d *Driver) GetCapabilities(_ context.Context, req *pb.GetCredentialDriverCapabilitiesRequest) (*pb.GetCredentialDriverCapabilitiesResponse, error) {
	if req == nil || req.Gateway == nil || req.Gateway.ProtocolVersion == nil {
		return nil, status.Error(codes.FailedPrecondition, "gateway protocol metadata required")
	}
	g := req.Gateway
	if g.ProtocolVersion.Major != 1 {
		return nil, status.Error(codes.FailedPrecondition, "unsupported credential protocol major version")
	}
	for _, s := range []string{g.ImplementationName, g.ImplementationVersion} {
		if strings.TrimSpace(s) == "" || len(s) > 128 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
			return nil, status.Error(codes.InvalidArgument, "invalid gateway implementation metadata")
		}
	}
	for _, caps := range [][]string{g.SupportedCapabilities, g.RequiredCapabilities} {
		if len(caps) > 128 {
			return nil, status.Error(codes.InvalidArgument, "too many gateway capabilities")
		}
		seen := make(map[string]bool, len(caps))
		for _, c := range caps {
			if !validCapability(c) || seen[c] {
				return nil, status.Error(codes.InvalidArgument, "invalid gateway capabilities")
			}
			seen[c] = true
		}
	}
	supported := false
	for _, c := range g.SupportedCapabilities {
		if c == contract {
			supported = true
		}
	}
	if !supported {
		return nil, status.Error(codes.FailedPrecondition, "gateway does not support credential contract")
	}
	for _, c := range g.RequiredCapabilities {
		if c != contract {
			return nil, status.Error(codes.FailedPrecondition, "gateway requires unsupported capability")
		}
	}
	return &pb.GetCredentialDriverCapabilitiesResponse{DriverName: Name, DriverVersion: Version, BackendKind: "composite", Extension: &ext.PeerMetadata{
		ProtocolVersion: &ext.ProtocolVersion{Major: 1, Minor: 0}, ImplementationName: "openshell/credential-bridge", ImplementationVersion: Version,
		SupportedCapabilities: []string{contract}, RequiredCapabilities: []string{contract},
	}}, nil
}

func capabilityRune(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-'
}

func validCapability(c string) bool {
	if len(c) > 128 || !strings.HasPrefix(c, "openshell.") {
		return false
	}
	parts := strings.Split(c, ".")
	if len(parts) < 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, b := range []byte(p) {
			if !capabilityRune(b) {
				return false
			}
		}
	}
	return true
}

func (d *Driver) StoreCredential(ctx context.Context, req *pb.StoreCredentialRequest) (*pb.StoreCredentialResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "credential request required")
	}
	owner := rpcOwner(req.Workspace, req.ProviderId, req.Provider, req.CredentialKey)
	if err := validateOwner(owner); err != nil {
		return nil, err
	}
	owner.ObjectID = req.GetObjectId()
	if owner.ObjectID == "" {
		owner.ObjectID = owner.ProviderID
	}
	if !validIdentity(owner.ObjectID) {
		return nil, status.Error(codes.InvalidArgument, "invalid object_id")
	}

	kind := storage.TypeManaged
	var ref credentialReference
	if strings.HasPrefix(req.Value, "hcv:") {
		kind = storage.TypeReference
		var err error
		ref, err = d.authorizedReference(req.Value, owner.Workspace)
		if err != nil {
			return nil, err
		}
	} else if !d.options.AllowManaged {
		return nil, status.Error(codes.PermissionDenied, "managed credential storage is disabled")
	} else if req.Value == "" {
		return nil, status.Error(codes.InvalidArgument, "credential value is required")
	}

	if req.ExistingHandle != nil {
		key, err := d.parseHandle(req.ExistingHandle, owner)
		if err != nil {
			return nil, err
		}
		if key.ObjectType != kind {
			return nil, status.Error(codes.FailedPrecondition, "cannot change a credential handle's backend")
		}
		obj, err := d.get(ctx, key, owner)
		if err != nil {
			return nil, err
		}
		if obj.Owner.ObjectID != owner.ObjectID {
			return nil, status.Error(codes.PermissionDenied, "credential object identity mismatch")
		}
		previous, err := d.decode(obj)
		if err != nil {
			return nil, err
		}
		condition := storage.Condition{ExpectedResourceVersion: &obj.ResourceVersion}
		if err := d.put(ctx, key, owner, ref.Reference, req.Value, condition); err != nil {
			return nil, rpcError(err)
		}
		if kind == storage.TypeReference {
			// An out-of-scope old reference may still be replaced or deleted.
			ref, err := ParseReference(previous)
			if err == nil {
				d.resolverFor(owner.Workspace).Forget(ref)
			}
		}
		return &pb.StoreCredentialResponse{Handle: d.makeHandle(key, owner)}, nil
	}

	for range 16 {
		key := storage.Key{ObjectType: kind, ID: newID()}
		err := d.put(ctx, key, owner, ref.Reference, req.Value, storage.Condition{MustCreate: true})
		if errors.Is(err, storage.ErrAlreadyExists) {
			continue
		}
		if err != nil {
			return nil, rpcError(err)
		}
		return &pb.StoreCredentialResponse{Handle: d.makeHandle(key, owner)}, nil
	}
	return nil, status.Error(codes.Unavailable, "could not allocate credential handle")
}

func (d *Driver) DeleteCredential(ctx context.Context, req *pb.DeleteCredentialRequest) (*pb.DeleteCredentialResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "credential request required")
	}
	owner := rpcOwner(req.Workspace, req.ProviderId, req.Provider, req.CredentialKey)
	key, err := d.parseHandle(req.Handle, owner)
	if err != nil {
		return nil, err
	}
	for range 4 {
		obj, err := d.get(ctx, key, owner)
		if status.Code(err) == codes.NotFound {
			return &pb.DeleteCredentialResponse{}, nil
		}
		if err != nil {
			return nil, err
		}
		var ref backend.Reference
		if key.ObjectType == storage.TypeReference {
			value, err := d.decode(obj)
			if err != nil {
				return nil, err
			}
			ref, err = ParseReference(value)
			if err != nil {
				return nil, status.Error(codes.DataLoss, "invalid stored Vault reference")
			}
		}
		err = d.store.Delete(ctx, key, obj.ResourceVersion)
		if errors.Is(err, storage.ErrConflict) || errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, rpcError(err)
		}
		if key.ObjectType == storage.TypeReference {
			d.resolverFor(owner.Workspace).Forget(ref)
		}
		return &pb.DeleteCredentialResponse{}, nil
	}
	return nil, status.Error(codes.Aborted, "credential changed during deletion")
}

func (d *Driver) ResolveCredentials(ctx context.Context, req *pb.ResolveCredentialsRequest) (*pb.ResolveCredentialsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "credential request required")
	}
	if len(req.Credentials) > maxBatch {
		return nil, status.Error(codes.ResourceExhausted, "credential batch exceeds 256 handles")
	}
	type query struct {
		key   storage.Key
		owner storage.Owner
	}
	queries := make([]query, len(req.Credentials))
	ids := make(map[string]bool, len(queries))
	for i, c := range req.Credentials {
		if c == nil || strings.TrimSpace(c.RequestId) == "" || len(c.RequestId) > 512 || ids[c.RequestId] {
			return nil, status.Error(codes.InvalidArgument, "unique nonempty request_id required")
		}
		ids[c.RequestId] = true
		owner := rpcOwner(c.Workspace, c.ProviderId, c.Provider, c.CredentialKey)
		key, err := d.parseHandle(c.Handle, owner)
		if err != nil {
			return nil, err
		}
		queries[i] = query{key, owner}
	}
	if err := ctx.Err(); err != nil {
		return nil, rpcError(err)
	}
	result := &pb.ResolveCredentialsResponse{Credentials: make([]*pb.ResolvedCredential, len(queries))}
	// Group by workspace: each workspace reads under its own Vault identity, so
	// one batch cannot borrow another workspace's authorization.
	type referenceBatch struct {
		refs       []backend.Reference
		indices    []int
		transforms []fieldTransform
	}
	batches := make(map[string]*referenceBatch)
	var order []string
	for i, q := range queries {
		obj, err := d.get(ctx, q.key, q.owner)
		if err != nil {
			return nil, err
		}
		value, err := d.decode(obj)
		if err != nil {
			return nil, err
		}
		c := &pb.ResolvedCredential{RequestId: req.Credentials[i].RequestId}
		if q.key.ObjectType == storage.TypeReference {
			ref, err := d.authorizedReference(value, q.owner.Workspace)
			if err != nil {
				return nil, err
			}
			if d.options.MemoryTokens != nil {
				owner := tokenregistry.Owner{Workspace: q.owner.Workspace, ProviderID: q.owner.ProviderID, Provider: q.owner.Provider, CredentialKey: q.owner.CredentialKey}
				profileID := d.options.MemoryTokens.ProfileID(owner, value)
				memory, matched, err := d.options.MemoryTokens.Lookup(ctx, owner, value)
				if matched {
					if profileID == "" {
						profileID = d.options.MemoryTokens.ProfileID(owner, value)
					}
					if err != nil {
						d.logMemory("memory_token_resolve_failed", owner, profileID, req.Credentials[i].RequestId, memoryTokenCategory(err))
						return nil, memoryTokenError(err)
					}
					d.logMemory("memory_token_cache_hit", owner, profileID, req.Credentials[i].RequestId, "")
					c.Value = memory.Token
					c.ExpirationTime = timestamppb.New(memory.ExpiresAt)
					result.Credentials[i] = c
					continue
				}
			}
			b := batches[q.owner.Workspace]
			if b == nil {
				b = &referenceBatch{}
				batches[q.owner.Workspace] = b
				order = append(order, q.owner.Workspace)
			}
			b.refs = append(b.refs, ref.Reference)
			b.transforms = append(b.transforms, ref.transform)
			b.indices = append(b.indices, i)
		} else {
			c.Value = value
		}
		result.Credentials[i] = c
	}
	for _, workspace := range order {
		b := batches[workspace]
		values, err := d.resolverFor(workspace).Resolve(ctx, b.refs)
		if err != nil {
			return nil, rpcError(err)
		}
		for i, at := range b.indices {
			value, err := b.transforms[i].apply(values[i])
			if err != nil {
				return nil, err
			}
			result.Credentials[at].Value = value
		}
	}
	return result, nil
}

func (d *Driver) logMemory(event string, owner tokenregistry.Owner, profileID, requestID, category string) {
	logger := d.options.Logger
	if logger == nil {
		return
	}
	attrs := []any{
		"workspace", owner.Workspace, "provider_id", owner.ProviderID, "provider_name", owner.Provider,
		"credential_key", owner.CredentialKey, "profile_id", profileID, "request_id", safeRequestID(requestID),
	}
	if category != "" {
		attrs = append(attrs, "error_category", category)
		logger.Warn("private_key_jwt "+event, attrs...)
		return
	}
	logger.Debug("private_key_jwt "+event, attrs...)
}

func memoryTokenCategory(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "unavailable"
	}
}

func safeRequestID(value string) string {
	if value != "" && len(value) <= 128 {
		for _, r := range value {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.' && r != ':' {
				value = ""
				break
			}
		}
		if value != "" {
			return value
		}
	}
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:8])
}

func memoryTokenError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "memory credential request canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "memory credential request timed out")
	default:
		return status.Error(codes.Unavailable, "private_key_jwt memory credential unavailable")
	}
}

func rpcError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "credential request canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "credential request timed out")
	case errors.Is(err, backend.ErrForbidden):
		return status.Error(codes.PermissionDenied, "vault permission denied")
	case errors.Is(err, backend.ErrNotFound):
		return status.Error(codes.NotFound, "credential not found")
	case errors.Is(err, storage.ErrNotFound):
		return status.Error(codes.NotFound, "credential handle not found")
	case errors.Is(err, storage.ErrConflict):
		return status.Error(codes.Aborted, "credential changed concurrently")
	case errors.Is(err, storage.ErrUnavailable):
		return status.Error(codes.Unavailable, "credential storage unavailable")
	case errors.Is(err, backend.ErrUnauthenticated):
		return status.Error(codes.Unauthenticated, "vault authentication failed")
	case errors.Is(err, backend.ErrResourceExhausted):
		return status.Error(codes.ResourceExhausted, "credential response budget exhausted")
	case errors.Is(err, backend.ErrInvalidData):
		return status.Error(codes.FailedPrecondition, "credential must be a nonempty string")
	case errors.Is(err, backend.ErrTLS):
		return status.Error(codes.FailedPrecondition, "vault tls verification failed")
	case errors.Is(err, backend.ErrTransient), errors.Is(err, backend.ErrUnavailable):
		return status.Error(codes.Unavailable, "vault unavailable")
	default:
		return status.Error(codes.Internal, "credential operation failed")
	}
}
