package driver

import (
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// lateResolver appears after the driver is built, the way an API-onboarded
// tenant's identity does: Options.Resolvers is consulted per call, so the
// tenant's own Vault persona starts serving reads without a restart.
func TestOnboardedTenantServesItsOwnReads(t *testing.T) {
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

	// The default identity may read only team/none; the onboarded tenant may
	// read team/tenant-a and nothing else, standing in for its Vault policy.
	fallback := &identityResolver{name: "default", allowed: "teams/team-a", value: "default-value"}
	tenant := &identityResolver{name: "tenant", allowed: "teams/team-a", value: "tenant-value"}
	registered := (func() *identityResolver { return nil })()
	d := New(fallback, db, codec, Options{
		AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "teams/"}},
		WorkspacePrefixes: func(ws string) ([]backend.Prefix, bool) {
			if ws == "tenant-a" {
				return []backend.Prefix{{Mount: "secret", Prefix: "teams/team-a"}}, true
			}
			return nil, false
		},
		// The cast keeps a nil registered from becoming a non-nil Resolver
		// interface, which would send reads to a nil identity instead of the
		// driver's default.
		Resolvers: func(ws string) Resolver {
			if registered == nil {
				return nil
			}
			return Resolver(registered)
		},
	})

	req := storeFor(t, d, "tenant-a", "KEY", "hcv:secret/data/teams/team-a#pat")
	resolve := func() *pb.ResolveCredentialsResponse {
		t.Helper()
		resp, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{
			Credentials: []*pb.ResolveCredentialRequest{req},
		})
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		return resp
	}

	if got := resolve().Credentials[0].Value; got != "default-value" {
		t.Fatalf("before onboarding: %q, want the default identity", got)
	}
	if fallback.calls != 1 {
		t.Fatalf("default identity calls = %d, want 1", fallback.calls)
	}

	registered = tenant // the tenant API onboards this workspace
	if got := resolve().Credentials[0].Value; got != "tenant-value" {
		t.Fatalf("after onboarding: %q, want the tenant's own identity", got)
	}
	if tenant.calls != 1 || fallback.calls != 1 {
		t.Fatalf("calls: default=%d tenant=%d, want 1 and 1", fallback.calls, tenant.calls)
	}

	// The tenant's prefixes are the boundary now: a sibling path passes the
	// global allowlist but is refused for this onboarded workspace, and the
	// tenant identity is never asked for it. StoreCredential authorizes
	// against the same prefixes, so the reference is minted while the
	// workspace still has no prefixes of its own.
	unmapped := New(fallback, db, codec, Options{AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "teams/"}}})
	other := storeFor(t, unmapped, "tenant-a", "OTHER", "hcv:secret/data/teams/team-b#pat")

	_, err = d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{
		Credentials: []*pb.ResolveCredentialRequest{{
			RequestId: "OTHER", Workspace: "tenant-a", ProviderId: "uuid", Provider: "provider",
			CredentialKey: "OTHER", Handle: other.Handle,
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "onboarded prefixes") {
		t.Fatalf("a reference outside the tenant's prefixes: err = %v, want a prefix refusal", err)
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("refusal code = %v, want PermissionDenied", status.Code(err))
	}
	if tenant.calls != 1 {
		t.Fatalf("tenant identity calls = %d, want 1: the refused reference must not reach Vault", tenant.calls)
	}
}
