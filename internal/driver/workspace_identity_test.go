package driver

import (
	"context"
	"path/filepath"
	"testing"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// identityResolver records which identity served a read, and returns a value
// only that identity is entitled to. It stands in for a Vault role's policy.
type identityResolver struct {
	name    string
	allowed string // the only path this identity may read
	value   string
	calls   int
	forgot  []backend.Reference
}

func (r *identityResolver) Resolve(_ context.Context, refs []backend.Reference) ([]string, error) {
	r.calls++
	values := make([]string, len(refs))
	for i, ref := range refs {
		if ref.Path != r.allowed {
			return nil, backend.ErrForbidden
		}
		values[i] = r.value
	}
	return values, nil
}

func (r *identityResolver) Forget(ref backend.Reference) { r.forgot = append(r.forgot, ref) }

// identityDriver builds a driver whose default identity may read nothing, so a
// read that succeeds must have gone through a mapped workspace identity.
func identityDriver(t *testing.T, resolvers func(string) Resolver) *Driver {
	t.Helper()
	codec, err := crypto.New(make([]byte, 32), "exercise")
	if err != nil {
		t.Fatal(err)
	}
	db, err := gormstore.Open(t.Context(), filepath.Join(t.TempDir(), "credentials.db"), codec.Tag("storage-key-check", "exercise"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	fallback := &identityResolver{name: "default", allowed: "team/none", value: "default-value"}
	return New(fallback, db, codec, Options{
		AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}},
		Resolvers:       resolvers,
	})
}

func storeFor(t *testing.T, d *Driver, workspace, key, reference string) *pb.ResolveCredentialRequest {
	t.Helper()
	resp, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{
		Workspace: workspace, ProviderId: "uuid", Provider: "provider", CredentialKey: key, Value: reference,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &pb.ResolveCredentialRequest{
		RequestId: key, Workspace: workspace, ProviderId: "uuid", Provider: "provider",
		CredentialKey: key, Handle: resp.Handle,
	}
}

// A workspace resolves under its own identity, and a batch spanning two
// workspaces uses both — neither borrows the other's authorization.
func TestResolveUsesTheWorkspaceIdentity(t *testing.T) {
	t.Parallel()
	a := &identityResolver{name: "role-a", allowed: "team/a", value: "value-a"}
	b := &identityResolver{name: "role-b", allowed: "team/b", value: "value-b"}
	d := identityDriver(t, func(ws string) Resolver {
		switch ws {
		case "tenant-a":
			return a
		case "tenant-b":
			return b
		}
		return nil
	})

	reqA := storeFor(t, d, "tenant-a", "KEY_A", "hcv:secret/data/team/a#pat")
	reqB := storeFor(t, d, "tenant-b", "KEY_B", "hcv:secret/data/team/b#pat")

	resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{
		Credentials: []*pb.ResolveCredentialRequest{reqA, reqB},
	})
	if err != nil {
		t.Fatalf("resolve across workspaces: %v", err)
	}
	if resp.Credentials[0].Value != "value-a" || resp.Credentials[1].Value != "value-b" {
		t.Fatalf("values crossed identities: %q %q", resp.Credentials[0].Value, resp.Credentials[1].Value)
	}
	if a.calls != 1 || b.calls != 1 {
		t.Fatalf("expected one call per identity, got a=%d b=%d", a.calls, b.calls)
	}
}

// An identity must not read a path its own policy forbids, even when another
// workspace in the same batch may read it.
func TestIdentityCannotBorrowAnotherWorkspaceAuthorization(t *testing.T) {
	t.Parallel()
	a := &identityResolver{name: "role-a", allowed: "team/a", value: "value-a"}
	b := &identityResolver{name: "role-b", allowed: "team/b", value: "value-b"}
	d := identityDriver(t, func(ws string) Resolver {
		switch ws {
		case "tenant-a":
			return a
		case "tenant-b":
			return b
		}
		return nil
	})

	// tenant-b holds a reference to tenant-a's path. The allowlist permits the
	// path, so only the identity boundary can stop this.
	req := storeFor(t, d, "tenant-b", "KEY", "hcv:secret/data/team/a#pat")
	_, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{
		Credentials: []*pb.ResolveCredentialRequest{req},
	})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
	if a.calls != 0 {
		t.Fatal("tenant-b reached tenant-a's identity")
	}
}

// A workspace with no mapping keeps using the default identity.
func TestUnmappedWorkspaceUsesTheDefaultIdentity(t *testing.T) {
	t.Parallel()
	codec, err := crypto.New(make([]byte, 32), "exercise")
	if err != nil {
		t.Fatal(err)
	}
	db, err := gormstore.Open(t.Context(), filepath.Join(t.TempDir(), "credentials.db"), codec.Tag("storage-key-check", "exercise"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	fallback := &identityResolver{name: "default", allowed: "team/a", value: "default-value"}
	d := New(fallback, db, codec, Options{
		AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}},
		Resolvers: func(ws string) Resolver {
			if ws == "tenant-a" {
				return &identityResolver{allowed: "team/other"}
			}
			return nil
		},
	})
	req := storeFor(t, d, "unmapped", "KEY", "hcv:secret/data/team/a#pat")
	resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{
		Credentials: []*pb.ResolveCredentialRequest{req},
	})
	if err != nil {
		t.Fatalf("unmapped workspace: %v", err)
	}
	if resp.Credentials[0].Value != "default-value" || fallback.calls != 1 {
		t.Fatalf("default identity not used: %q calls=%d", resp.Credentials[0].Value, fallback.calls)
	}
}

// Deleting forgets in the owning workspace's cache, not the default's.
func TestDeleteForgetsInTheOwningIdentityCache(t *testing.T) {
	t.Parallel()
	a := &identityResolver{name: "role-a", allowed: "team/a", value: "value-a"}
	fallback := &identityResolver{name: "default", allowed: "team/none"}
	codec, err := crypto.New(make([]byte, 32), "exercise")
	if err != nil {
		t.Fatal(err)
	}
	db, err := gormstore.Open(t.Context(), filepath.Join(t.TempDir(), "credentials.db"), codec.Tag("storage-key-check", "exercise"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	d := New(fallback, db, codec, Options{
		AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}},
		Resolvers: func(ws string) Resolver {
			if ws == "tenant-a" {
				return a
			}
			return nil
		},
	})
	req := storeFor(t, d, "tenant-a", "KEY", "hcv:secret/data/team/a#pat")
	if _, err := d.DeleteCredential(t.Context(), &pb.DeleteCredentialRequest{
		Workspace: "tenant-a", ProviderId: "uuid", Provider: "provider", CredentialKey: "KEY", Handle: req.Handle,
	}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(a.forgot) != 1 {
		t.Fatalf("owning identity cache not invalidated: %v", a.forgot)
	}
	if len(fallback.forgot) != 0 {
		t.Fatal("the default cache was invalidated for another workspace")
	}
}

// Two workspaces mapped to the same role still get separate caches, so a value
// cached for one is never served to the other from cache.
func TestSeparateCachesPerWorkspace(t *testing.T) {
	t.Parallel()
	reads := 0
	reader := readerFunc(func(_ context.Context, _, p string) (map[string]any, error) {
		reads++
		return map[string]any{"pat": "value-" + p}, nil
	})
	makeCache := func() Resolver {
		r, err := cache.New(reader, "", cache.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	d := identityDriver(t, func(ws string) Resolver {
		switch ws {
		case "tenant-a":
			return makeCache()
		case "tenant-b":
			return makeCache()
		}
		return nil
	})
	reqA := storeFor(t, d, "tenant-a", "KEY", "hcv:secret/data/team/a#pat")
	reqB := storeFor(t, d, "tenant-b", "KEY", "hcv:secret/data/team/a#pat")
	reqB.RequestId = "KEY_B" // request_id must be unique within a batch
	resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{
		Credentials: []*pb.ResolveCredentialRequest{reqA, reqB},
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if resp.Credentials[0].Value != resp.Credentials[1].Value {
		t.Fatal("same path resolved differently")
	}
	if reads != 2 {
		t.Fatalf("expected one read per workspace cache, got %d", reads)
	}
}

func TestBrokerUsesRequestIdentityWithoutPrefixes(t *testing.T) {
	a := &identityResolver{allowed: "finance/prod/payroll", value: "first"}
	b := &identityResolver{allowed: "other/redis", value: "second"}
	d := identityDriver(t, func(ws string) Resolver {
		switch ws {
		case "a":
			return a
		case "b":
			return b
		}
		return nil
	})
	d.options.AllowedPrefixes = nil
	d.options.AuthorizeField = func(string, backend.Reference) bool { return true }
	d.options.WorkspacePrefixes = func(string) ([]backend.Prefix, bool) {
		t.Fatal("broker inferred a directory from a workspace")
		return nil, true
	}
	for _, ws := range []string{"", "unknown"} {
		if _, err := d.authorizedReference("hcv:global/kv/data/finance/prod/payroll#password", ws); status.Code(err) != codes.PermissionDenied {
			t.Fatal("unbound workspace accepted")
		}
	}
	if _, err := d.authorizedReference("hcv:global/kv/data/../db#password", "a"); status.Code(err) != codes.InvalidArgument {
		t.Fatal("invalid path accepted")
	}
	reqA := storeFor(t, d, "a", "A", "hcv:global/kv/data/finance/prod/payroll#password")
	reqB := storeFor(t, d, "b", "B", "hcv:secret/data/other/redis#password")
	resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{reqA, reqB}})
	if err != nil || len(resp.Credentials) != 2 || resp.Credentials[0].Value != "first" || resp.Credentials[1].Value != "second" {
		t.Fatal("request identity routing failed")
	}
	cross := storeFor(t, d, "a", "C", "hcv:secret/data/other/redis#password")
	if _, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{cross}}); status.Code(err) != codes.PermissionDenied || a.calls != 2 || b.calls != 1 {
		t.Fatal("wrong identity on denied read")
	}
}
