package privatejwt

import (
	"context"
	"strings"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/protobuf/types/known/durationpb"
)

type rebindingOwner struct {
	key, ref string
}

type rebindingWant struct {
	key, ref, grant string
}

// TestControllerNamedCredentialRebinding covers name-stable env/ref rebinding
// in a single reconcile. On e820ffe this is expected to fail: outgoing
// unregisterBindings can delete the replacement registered earlier in the
// same pass.
func TestControllerNamedCredentialRebinding(t *testing.T) {
	tests := []struct {
		name   string
		setup  func() *openshell.ProviderProfile
		mutate func(*openshell.ProviderProfile)
		want   []rebindingWant
		gone   []rebindingOwner
	}{
		{
			name:  "two credentials keep names and swap env primary plus access_token_ref",
			setup: testTwoCredentialProfile,
			mutate: func(profile *openshell.ProviderProfile) {
				swapNamedEnvAndAccessTokenRef(profile, "api_token", "billing_token")
			},
			want: []rebindingWant{
				{key: "BILLING_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token", grant: "api_token/api-client"},
				{key: "ACCESS_TOKEN", ref: "hcv:secret/data/tokens/api#access_token", grant: "billing_token/billing-client"},
				{key: "API_TOKEN", ref: "hcv:secret/data/tokens/api#access_token", grant: "billing_token/billing-client"},
			},
			gone: []rebindingOwner{
				{key: "ACCESS_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token"},
				{key: "API_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token"},
				{key: "BILLING_TOKEN", ref: "hcv:secret/data/tokens/api#access_token"},
			},
		},
		{
			name:  "three credentials cycle env primary plus access_token_ref",
			setup: testThreeCredentialProfile,
			mutate: func(profile *openshell.ProviderProfile) {
				rotateNamedEnvAndAccessTokenRef(profile, []string{"alpha_token", "beta_token", "gamma_token"})
			},
			want: []rebindingWant{
				{key: "BETA_TOKEN", ref: "hcv:secret/data/tokens/beta#access_token", grant: "alpha_token/alpha-client"},
				{key: "GAMMA_TOKEN", ref: "hcv:secret/data/tokens/gamma#access_token", grant: "beta_token/beta-client"},
				{key: "ALPHA_TOKEN", ref: "hcv:secret/data/tokens/alpha#access_token", grant: "gamma_token/gamma-client"},
			},
			gone: []rebindingOwner{
				{key: "ALPHA_TOKEN", ref: "hcv:secret/data/tokens/beta#access_token"},
				{key: "BETA_TOKEN", ref: "hcv:secret/data/tokens/gamma#access_token"},
				{key: "GAMMA_TOKEN", ref: "hcv:secret/data/tokens/alpha#access_token"},
				{key: "ALPHA_TOKEN", ref: "hcv:secret/data/tokens/gamma#access_token"},
				{key: "BETA_TOKEN", ref: "hcv:secret/data/tokens/alpha#access_token"},
				{key: "GAMMA_TOKEN", ref: "hcv:secret/data/tokens/beta#access_token"},
			},
		},
		{
			name:  "swap env and ref then reverse credential discovery order",
			setup: testTwoCredentialProfile,
			mutate: func(profile *openshell.ProviderProfile) {
				swapNamedEnvAndAccessTokenRef(profile, "api_token", "billing_token")
				n := len(profile.Credentials)
				for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
					profile.Credentials[i], profile.Credentials[j] = profile.Credentials[j], profile.Credentials[i]
				}
			},
			want: []rebindingWant{
				{key: "BILLING_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token", grant: "api_token/api-client"},
				{key: "ACCESS_TOKEN", ref: "hcv:secret/data/tokens/api#access_token", grant: "billing_token/billing-client"},
				{key: "API_TOKEN", ref: "hcv:secret/data/tokens/api#access_token", grant: "billing_token/billing-client"},
			},
			gone: []rebindingOwner{
				{key: "ACCESS_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token"},
				{key: "API_TOKEN", ref: "hcv:secret/data/tokens/billing#access_token"},
				{key: "BILLING_TOKEN", ref: "hcv:secret/data/tokens/api#access_token"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := tt.setup()
			for _, credential := range profile.Credentials {
				name := credential.GetName()
				if profile.Annotations[credentialAnnotation(name, "kind")] == KindPrivateJWTRefresh {
					profile.Annotations[credentialAnnotation(name, "source_poll_interval")] = "1ns"
				}
			}
			gatewayFake := &fakeControllerGateway{
				providers: []*datamodel.Provider{testProviderType("p1", "one", profile.GetId())},
				profiles:  map[string]*openshell.ProviderProfile{profile.GetId(): profile},
			}
			controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b", "key-c"}}, &fakeControllerWriter{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			controller.minterFactory = func(contract Contract) (Minter, error) {
				return labeledMinter{label: contract.CredentialName + "/" + contract.ClientID}, nil
			}
			controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
			tt.mutate(profile)
			controller.reconcileWorkspace(context.Background(), controller.workspaces[0])

			for _, want := range tt.want {
				got, matched, lookupErr := resolveBinding(controller, want.key, want.ref)
				if lookupErr != nil || !matched {
					t.Fatalf("after one reconcile %s %s matched=%v err=%v", want.key, want.ref, matched, lookupErr)
				}
				if !strings.Contains(got, want.grant) {
					t.Fatalf("after one reconcile %s %s = %q, want grant %q", want.key, want.ref, got, want.grant)
				}
				for _, other := range tt.want {
					if other.grant == want.grant {
						continue
					}
					if strings.Contains(got, other.grant) {
						t.Fatalf("after one reconcile %s %s mixed grant %q in %q", want.key, want.ref, other.grant, got)
					}
				}
			}
			for _, gone := range tt.gone {
				if _, matched, lookupErr := resolveBinding(controller, gone.key, gone.ref); lookupErr != nil {
					t.Fatalf("stale %s %s err=%v", gone.key, gone.ref, lookupErr)
				} else if matched {
					t.Fatalf("stale binding remained for %s %s", gone.key, gone.ref)
				}
			}
		})
	}
}

func resolveBinding(controller *Controller, key, reference string) (string, bool, error) {
	value, matched, err := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{
		Workspace: "team-a", ProviderID: "p1", Provider: "one", CredentialKey: key,
	}, reference)
	if err != nil {
		return "", matched, err
	}
	if !matched {
		return "", false, nil
	}
	return value.Token, true, nil
}

func swapNamedEnvAndAccessTokenRef(profile *openshell.ProviderProfile, aName, bName string) {
	var a, b *openshell.ProviderProfileCredential
	for _, credential := range profile.Credentials {
		switch credential.GetName() {
		case aName:
			a = credential
		case bName:
			b = credential
		}
	}
	a.EnvVars, b.EnvVars = b.EnvVars, a.EnvVars
	ak := credentialAnnotation(aName, "access_token_ref")
	bk := credentialAnnotation(bName, "access_token_ref")
	profile.Annotations[ak], profile.Annotations[bk] = profile.Annotations[bk], profile.Annotations[ak]
}

func rotateNamedEnvAndAccessTokenRef(profile *openshell.ProviderProfile, names []string) {
	creds := make(map[string]*openshell.ProviderProfileCredential, len(names))
	for _, credential := range profile.Credentials {
		creds[credential.GetName()] = credential
	}
	firstEnv := append([]string(nil), creds[names[0]].EnvVars...)
	firstRef := profile.Annotations[credentialAnnotation(names[0], "access_token_ref")]
	for i := 0; i < len(names)-1; i++ {
		next := creds[names[i+1]]
		creds[names[i]].EnvVars = append([]string(nil), next.EnvVars...)
		profile.Annotations[credentialAnnotation(names[i], "access_token_ref")] = profile.Annotations[credentialAnnotation(names[i+1], "access_token_ref")]
	}
	last := names[len(names)-1]
	creds[last].EnvVars = firstEnv
	profile.Annotations[credentialAnnotation(last, "access_token_ref")] = firstRef
}

func testThreeCredentialProfile() *openshell.ProviderProfile {
	managed := []struct {
		name, env, keyRef, tokenRef, client, tokenURL string
	}{
		{"alpha_token", "ALPHA_TOKEN", "hcv:secret/data/keys/alpha#private_key", "hcv:secret/data/tokens/alpha#access_token", "alpha-client", "https://idp-a.example.com/token"},
		{"beta_token", "BETA_TOKEN", "hcv:secret/data/keys/beta#private_key", "hcv:secret/data/tokens/beta#access_token", "beta-client", "https://idp-b.example.com/token"},
		{"gamma_token", "GAMMA_TOKEN", "hcv:secret/data/keys/gamma#private_key", "hcv:secret/data/tokens/gamma#access_token", "gamma-client", "https://idp-c.example.com/token"},
	}
	profile := &openshell.ProviderProfile{
		Id:          "cycle-oidc",
		Annotations: map[string]string{},
	}
	for _, item := range managed {
		profile.Credentials = append(profile.Credentials, &openshell.ProviderProfileCredential{
			Name:    item.name,
			EnvVars: []string{item.env},
			Refresh: &openshell.ProviderCredentialRefresh{
				Strategy:      openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL,
				TokenUrl:      item.tokenURL,
				RefreshBefore: durationpb.New(DefaultRefreshBefore),
			},
		})
		profile.Annotations[credentialAnnotation(item.name, "kind")] = KindPrivateJWTRefresh
		profile.Annotations[credentialAnnotation(item.name, "private_key_ref")] = item.keyRef
		profile.Annotations[credentialAnnotation(item.name, "access_token_ref")] = item.tokenRef
		profile.Annotations[credentialAnnotation(item.name, "client_id")] = item.client
	}
	return profile
}
