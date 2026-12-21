package active

import (
	"context"
	"errors"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/privatejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"io"
	"log/slog"
	"testing"
)

type fakeGateway struct {
	profile     *pb.ProviderProfile
	partial     bool
	binding     *pb.ActiveCredentialBinding
	fail        bool
	writes      int
	generations []string
}

func (f *fakeGateway) ListActiveBindings(_ context.Context, _ string, _ string, page string) (*pb.ListActiveCredentialBindingsResponse, error) {
	if f.binding == nil {
		return &pb.ListActiveCredentialBindingsResponse{}, nil
	}
	if f.partial {
		if page != "" {
			return nil, errors.New("snapshot expired")
		}
		return &pb.ListActiveCredentialBindingsResponse{Bindings: []*pb.ActiveCredentialBinding{f.binding}, NextPageToken: "next"}, nil
	}
	return &pb.ListActiveCredentialBindingsResponse{Bindings: []*pb.ActiveCredentialBinding{f.binding}}, nil
}
func (f *fakeGateway) GetProvider(context.Context, string, string) (*model.Provider, error) {
	return &model.Provider{Metadata: &model.ObjectMeta{Id: "id", Workspace: "ws", Name: "provider", ResourceVersion: f.binding.ProviderResourceVersion}, Type: "profile"}, nil
}
func (f *fakeGateway) GetProviderProfileAtScope(context.Context, string, string) (*pb.ProviderProfile, error) {
	if f.profile != nil {
		return f.profile, nil
	}
	return &pb.ProviderProfile{Id: "profile"}, nil
}
func (f *fakeGateway) PublishActiveGeneration(_ context.Context, _ *pb.ActiveCredentialBinding, g string) error {
	f.writes++
	f.generations = append(f.generations, g)
	if f.fail {
		return errors.New("uncertain")
	}
	return nil
}

type fakeDriver struct {
	value string
	reads int
	deny  bool
}

func (f *fakeDriver) ActiveReference(context.Context, storage.Owner, *model.CredentialHandle) (string, error) {
	return "hcv:secret/data/team/a#key", nil
}
func (f *fakeDriver) ReadActiveReference(context.Context, storage.Owner, *model.CredentialHandle, string) (string, error) {
	f.reads++
	if f.deny {
		return "", errors.New("denied")
	}
	return f.value, nil
}

func TestColdPublicationPendingBaselineChangeAndRestart(t *testing.T) {
	f := &fakeGateway{binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "A"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	c.Reconcile(t.Context())
	if f.writes != 1 || d.reads != 2 {
		t.Fatal("cold or unchanged reconciliation incorrect")
	}
	d.value = "B"
	f.fail = true
	c.Reconcile(t.Context())
	pending := f.generations[len(f.generations)-1]
	d.value = "C"
	f.fail = false
	c.Reconcile(t.Context())
	if f.generations[len(f.generations)-1] == pending {
		t.Fatal("obsolete pending generation replayed")
	}
	c.Reconcile(t.Context())
	if f.writes != 3 {
		t.Fatal("confirmation incorrectly marked newer cache value as published")
	}
	c.Reconcile(t.Context())
	if f.writes != 3 {
		t.Fatal("unchanged value loop")
	}
	d.deny = true
	c.Reconcile(t.Context())
	if f.writes != 3 {
		t.Fatal("deny published")
	}
	d.deny = false
	f.binding.Handle.Handle = "rebound"
	c.Reconcile(t.Context())
	if f.writes != 4 {
		t.Fatal("rebind not reconciled")
	}
	c.published = nil
	c.Reconcile(t.Context())
	if f.writes != 5 {
		t.Fatal("restart did not cold reconcile")
	}
	f.binding = nil
	c.Reconcile(t.Context())
	if f.writes != 5 || len(c.published) != 0 || len(c.pending) != 0 {
		t.Fatal("deleted binding published or retained publication bookkeeping")
	}
}

func TestColdDiscoveryExcludesPKJWTOutputWithoutRegistry(t *testing.T) {
	const prefix = "openshell.ai/credential-bridge/v1/credentials.key."
	profile := &pb.ProviderProfile{Id: "profile", Annotations: map[string]string{
		prefix + "kind": "private_jwt_refresh", prefix + "private_key_ref": "hcv:secret/data/team/sign#pem",
		prefix + "access_token_ref": "hcv:secret/data/team/a#key", prefix + "client_id": "fixture-client",
	}, Credentials: []*pb.ProviderProfileCredential{{Name: "key", EnvVars: []string{"KEY"}, Refresh: &pb.ProviderCredentialRefresh{Strategy: pb.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL, TokenUrl: "https://issuer.example.com/token"}}}}
	contracts, rejected := privatejwt.ParseContracts(profile)
	if len(contracts) != 1 || len(rejected) != 0 {
		t.Fatalf("invalid test contract: %v", rejected)
	}
	f := &fakeGateway{profile: profile, binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "ALIAS", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "must-not-read"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("cold synthetic output entered ordinary Vault refresh")
	}
	profile.Annotations[prefix+"client_id"] = ""
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("malformed profile failed open")
	}
}

func TestIncompleteInventoryDoesNotWarmOrPublish(t *testing.T) {
	f := &fakeGateway{partial: true, binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "A"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("partial snapshot caused warming/publication")
	}
	f.partial = false
	c.Reconcile(t.Context())
	if d.reads != 1 || f.writes != 1 {
		t.Fatal("complete snapshot did not recover automatically")
	}
}

func TestActiveControllerPolicyOnlyBrokerDoesNotRequireLegacyPrefixes(t *testing.T) {
	f := &fakeGateway{binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "A"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("legacy controller lost prefix gate")
	}
	c.PolicyOnlyBroker = true
	c.Reconcile(t.Context())
	if d.reads != 1 || f.writes != 1 {
		t.Fatal("authenticated policy-only path retained prefix gate")
	}
}
