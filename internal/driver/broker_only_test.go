package driver

import (
	"context"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestBrokerRoleOwnsWholeDocumentAuthority(t *testing.T) {
	reads := 0
	seeded := map[string]map[string]any{"granted": {"first": "A", "sibling": "B"}, "seeded-denied": {"first": "must-not-return"}}
	resolver, err := cache.New(readerFunc(func(_ context.Context, _, path string) (map[string]any, error) {
		reads++
		if path != "granted" {
			return nil, backend.ErrForbidden
		}
		return seeded[path], nil
	}), "", cache.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, resolver, true)
	a := stored(t, d, "FIRST", "hcv:secret/data/granted#first")
	b := stored(t, d, "SIBLING", "hcv:secret/data/granted#sibling")
	denied := stored(t, d, "DENIED", "hcv:secret/data/seeded-denied#first")
	if reads != 0 {
		t.Fatal("Store read Vault instead of storing a canonical owner-bound reference")
	}
	out, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{a, b}})
	if err != nil || len(out.Credentials) != 2 || out.Credentials[0].Value != "A" || out.Credentials[1].Value != "B" {
		t.Fatal("role-granted sibling fields denied", err)
	}
	if out, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{denied}}); out != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatal("seeded role-denied path returned a value")
	}
	for _, ws := range []string{"", "unknown", "default", "system"} {
		_, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: ws, ProviderId: "id", Provider: "provider", CredentialKey: "KEY", Value: "hcv:secret/data/granted#first"})
		if status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.InvalidArgument {
			t.Fatal("absent/wrong workspace acquired HCV authority", err)
		}
	}
}
func TestNoBrokerRejectsOldHandlesAndMemoryBeforeAnyIO(t *testing.T) {
	calls := 0
	r, _ := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		calls++
		return map[string]any{"key": "ambient"}, nil
	}), "", cache.Options{})
	d := testDriver(t, r, true)
	ref := "hcv:secret/data/granted#key"
	req := stored(t, d, "KEY", ref)
	d.options.MemoryTokens = tokenregistry.New()
	mints := 0
	owner := tokenregistry.Owner{Workspace: "tenant", ProviderID: "uuid", Provider: "provider", CredentialKey: "KEY"}
	if err := d.options.MemoryTokens.Register(owner, "profile", "fingerprint", ref, func(context.Context) (tokenregistry.Value, error) {
		mints++
		return tokenregistry.Value{Token: "memory", ExpiresAt: time.Now().Add(time.Minute)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	d.options.BrokerResolvers = nil
	if _, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{req}}); status.Code(err) != codes.PermissionDenied {
		t.Fatal("legacy handle or synthetic output used ambient authority", err)
	}
	if _, err := d.ReadActiveReference(t.Context(), storage.Owner{Workspace: "tenant", ProviderID: "uuid", Provider: "provider", CredentialKey: "KEY"}, req.Handle, ref); status.Code(err) != codes.PermissionDenied {
		t.Fatal("active path used ambient authority", err)
	}
	if calls != 0 || mints != 0 {
		t.Fatal("missing Broker reached reader or token dispatcher")
	}
}
