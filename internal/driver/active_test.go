package driver

import (
	"context"
	"errors"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
	"time"
)

func TestActiveReferenceExactOwnerAndReferenceType(t *testing.T) {
	d := testDriver(t, nil, true)
	req := stored(t, d, "KEY", "hcv:secret/data/team/a#key")
	owner := storage.Owner{Workspace: req.Workspace, ProviderID: req.ProviderId, Provider: req.Provider, CredentialKey: req.CredentialKey}
	ref, err := d.ActiveReference(t.Context(), owner, req.Handle)
	if err != nil || ref != "hcv:secret/data/team/a#key" {
		t.Fatal("active reference rejected", err)
	}
	owner.Workspace = "other"
	if _, err = d.ActiveReference(t.Context(), owner, req.Handle); status.Code(err) != codes.PermissionDenied {
		t.Fatal("spoofed owner accepted")
	}
	managed := stored(t, d, "MANAGED", "synthetic-managed-secret")
	owner.Workspace = req.Workspace
	owner.CredentialKey = managed.CredentialKey
	if _, err = d.ActiveReference(t.Context(), owner, managed.Handle); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("managed object accepted")
	}
}

func TestActiveReadFreshTransformAndMemoryOutputNeverMints(t *testing.T) {
	reads := 0
	encoded := "QQ=="
	resolver, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		reads++
		return map[string]any{"key": encoded}, nil
	}), "", cache.Options{TTL: time.Hour, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, resolver, false)
	reference := "hcv:secret/data/team/a#base64(key)"
	req := stored(t, d, "KEY", reference)
	owner := storage.Owner{Workspace: req.Workspace, ProviderID: req.ProviderId, Provider: req.Provider, CredentialKey: req.CredentialKey}
	value, err := d.ReadActiveReference(t.Context(), owner, req.Handle, reference)
	if err != nil || value != "A" {
		t.Fatal("transformed active read failed", err)
	}
	encoded = "Qg=="
	value, err = d.ReadActiveReference(t.Context(), owner, req.Handle, reference)
	if err != nil || value != "B" || reads != 2 {
		t.Fatal("active read reused request TTL", err)
	}
	if _, err = d.ReadActiveReference(t.Context(), owner, req.Handle, "hcv:secret/data/team/other#key"); status.Code(err) != codes.Aborted {
		t.Fatal("changed reference accepted")
	}
	d.options.MemoryTokens = tokenregistry.New()
	mints := 0
	err = d.options.MemoryTokens.Register(tokenregistry.Owner{Workspace: owner.Workspace, ProviderID: owner.ProviderID, Provider: owner.Provider, CredentialKey: owner.CredentialKey}, "profile", "contract", reference, func(context.Context) (tokenregistry.Value, error) {
		mints++
		return tokenregistry.Value{}, errors.New("must not mint")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReadActiveReference(t.Context(), owner, req.Handle, reference); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("memory output accepted")
	}
	if mints != 0 || reads != 2 {
		t.Fatal("ordinary poll invoked memory mint or Vault for a memory output")
	}
}

func TestActiveReadRejectsBindingBecomingMemoryOwnedInFlight(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	reads := 0
	resolver, err := cache.New(readerFunc(func(context.Context, string, string) (map[string]any, error) {
		reads++
		if reads == 1 {
			close(started)
			<-release
		}
		return map[string]any{"key": "fixture"}, nil
	}), "", cache.Options{TTL: time.Hour, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	d := testDriver(t, resolver, false)
	d.options.MemoryTokens = tokenregistry.New()
	reference := "hcv:secret/data/team/a#key"
	req := stored(t, d, "KEY", reference)
	owner := storage.Owner{Workspace: req.Workspace, ProviderID: req.ProviderId, Provider: req.Provider, CredentialKey: req.CredentialKey}
	done := make(chan error, 1)
	go func() { _, err := d.ReadActiveReference(t.Context(), owner, req.Handle, reference); done <- err }()
	<-started
	mints := 0
	err = d.options.MemoryTokens.Register(tokenregistry.Owner{Workspace: owner.Workspace, ProviderID: owner.ProviderID, Provider: owner.Provider, CredentialKey: owner.CredentialKey}, "profile", "contract", reference, func(context.Context) (tokenregistry.Value, error) {
		mints++
		return tokenregistry.Value{}, errors.New("must not mint")
	})
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if status.Code(<-done) != codes.FailedPrecondition {
		t.Fatal("in-flight output ownership change accepted")
	}
	_, err = resolver.Resolve(t.Context(), []backend.Reference{{Mount: "secret", Path: "team/a", Key: "key"}})
	if err != nil || reads != 2 || mints != 0 {
		t.Fatal("in-flight memory output left cached KV data or minted")
	}
}

func TestActivePolicyOnlyBrokerUsesExactIdentityAndLegacyKeepsPrefixes(t *testing.T) {
	role := &identityResolver{name: "role-a", allowed: "outside/granted", value: "A"}
	d := testDriver(t, nil, false)
	d.options.Resolvers = func(ws string) Resolver {
		if ws == "tenant-a" {
			return role
		}
		return nil
	}
	d.options.AuthorizeField = func(ws string, ref backend.Reference) bool {
		return ws == "tenant-a" && ref.Mount == "secret" && ref.Path == "outside/granted" && ref.Key == "pat"
	}
	locator := "hcv:secret/data/outside/granted#pat"
	req := storeFor(t, d, "tenant-a", "KEY", locator)
	owner := storage.Owner{Workspace: req.Workspace, ProviderID: req.ProviderId, Provider: req.Provider, CredentialKey: req.CredentialKey}
	if _, err := d.ReadActiveReference(t.Context(), owner, req.Handle, locator); err == nil || role.calls != 0 {
		t.Fatal("legacy/mapping prefix gate bypassed")
	}
	d.options.PolicyOnlyBroker = true
	if v, err := d.ReadActiveReference(t.Context(), owner, req.Handle, locator); err != nil || v != "A" || role.calls != 1 {
		t.Fatal("trusted policy-only identity not selected")
	}
	owner.Workspace = "default"
	if _, err := d.ReadActiveReference(t.Context(), owner, req.Handle, locator); err == nil {
		t.Fatal("owner fallback accepted")
	}
	owner.Workspace = req.Workspace
	d.options.Resolvers = nil
	if _, err := d.ReadActiveReference(t.Context(), owner, req.Handle, locator); err == nil || role.calls != 1 {
		t.Fatal("missing selected identity fell back")
	}
	d.options.AuthorizeField = nil
	d.options.AllowedPrefixes = []backend.Prefix{{Mount: "secret", Prefix: "outside/"}}
	if _, err := d.ReadActiveReference(t.Context(), owner, req.Handle, locator); err == nil || role.calls != 1 {
		t.Fatal("policy-only flag without Broker authorizer accepted")
	}
}
