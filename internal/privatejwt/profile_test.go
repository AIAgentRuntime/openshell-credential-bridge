package privatejwt

import (
	"strings"
	"testing"
	"time"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestParseContractsReadsNativeRefreshAndCredentialAnnotations(t *testing.T) {
	profile := testProfile()
	contracts, rejected := ParseContracts(profile)
	if len(rejected) != 0 {
		t.Fatalf("rejected = %v", rejected)
	}
	if len(contracts) != 1 {
		t.Fatalf("contracts = %d, want 1", len(contracts))
	}
	got := contracts[0]
	if got.CredentialName != "access_token" || got.CredentialKey != "ACCESS_TOKEN" {
		t.Fatalf("identity = %q/%q", got.CredentialName, got.CredentialKey)
	}
	if got.TokenEndpoint != "https://issuer.example.com/token" || got.Audience != got.TokenEndpoint {
		t.Fatalf("endpoint/audience = %q/%q", got.TokenEndpoint, got.Audience)
	}
	if got.ClientID != "client" {
		t.Fatalf("client = %q", got.ClientID)
	}
}

func TestParseContractsSkipsNonExternalAndUnknownAnnotations(t *testing.T) {
	profile := testProfile()
	profile.Annotations[AnnotationPrefix+"extra"] = "ok"
	profile.Credentials = append(profile.Credentials,
		&openshell.ProviderProfileCredential{Name: "static_pat", EnvVars: []string{"STATIC_PAT"}},
		&openshell.ProviderProfileCredential{
			Name: "gateway_oauth", EnvVars: []string{"OAUTH_TOKEN"},
			Refresh: &openshell.ProviderCredentialRefresh{Strategy: openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_OAUTH2_CLIENT_CREDENTIALS, TokenUrl: "https://issuer.example.com/token"},
		},
		&openshell.ProviderProfileCredential{
			Name: "other_external", EnvVars: []string{"OTHER_TOKEN"},
			Refresh: &openshell.ProviderCredentialRefresh{Strategy: openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL, TokenUrl: "https://issuer.example.com/token"},
		},
	)
	contracts, rejected := ParseContracts(profile)
	if len(rejected) != 0 || len(contracts) != 1 || contracts[0].CredentialName != "access_token" {
		t.Fatalf("contracts=%d rejected=%v", len(contracts), rejected)
	}
}

func TestParseContractsTwoExternalCredentials(t *testing.T) {
	profile := testTwoCredentialProfile()
	contracts, rejected := ParseContracts(profile)
	if len(rejected) != 0 || len(contracts) != 2 {
		t.Fatalf("contracts=%d rejected=%v", len(contracts), rejected)
	}
	if contracts[0].ClientID != "api-client" || contracts[1].ClientID != "billing-client" {
		t.Fatalf("clients = %q %q", contracts[0].ClientID, contracts[1].ClientID)
	}
	if contracts[0].CredentialKey != "ACCESS_TOKEN" || len(contracts[0].EnvVars) != 2 {
		t.Fatalf("aliases = %v", contracts[0].EnvVars)
	}
}

func TestParseContractsRejectsMissingTokenURLOnOptIn(t *testing.T) {
	profile := testProfile()
	profile.Credentials[0].Refresh.TokenUrl = ""
	_, rejected := ParseContracts(profile)
	if len(rejected) != 1 || !strings.Contains(rejected[0].Error(), "token_url") {
		t.Fatalf("rejected = %v", rejected)
	}
}

func TestParseContractsInsecureSkipVerify(t *testing.T) {
	profile := testProfile()
	contracts, rejected := ParseContracts(profile)
	if len(rejected) != 0 || contracts[0].InsecureSkipVerify {
		t.Fatalf("default insecure = %v rejected=%v", contracts[0].InsecureSkipVerify, rejected)
	}
	base := contracts[0].Fingerprint
	profile.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
	contracts, rejected = ParseContracts(profile)
	if len(rejected) != 0 || !contracts[0].InsecureSkipVerify {
		t.Fatalf("true insecure = %v rejected=%v", contracts[0].InsecureSkipVerify, rejected)
	}
	if contracts[0].Fingerprint == base {
		t.Fatal("insecure_skip_verify did not change contract fingerprint")
	}
	profile.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "maybe"
	_, rejected = ParseContracts(profile)
	if len(rejected) != 1 || !strings.Contains(rejected[0].Error(), "insecure_skip_verify") {
		t.Fatalf("rejected = %v", rejected)
	}
}

func TestParseContractsIgnoresMaxLifetimeForAssertionTTL(t *testing.T) {
	profile := testProfile()
	profile.Credentials[0].Refresh.MaxLifetime = durationpb.New(5 * time.Minute)
	contracts, rejected := ParseContracts(profile)
	if len(rejected) != 0 || contracts[0].AssertionTTL != DefaultAssertionTTL {
		t.Fatalf("assertion TTL = %s rejected=%v", contracts[0].AssertionTTL, rejected)
	}
}

func testTwoCredentialProfile() *openshell.ProviderProfile {
	return &openshell.ProviderProfile{
		Id: "billing-oidc",
		Credentials: []*openshell.ProviderProfileCredential{
			{
				Name: "api_token", EnvVars: []string{"ACCESS_TOKEN", "API_TOKEN"},
				Refresh: &openshell.ProviderCredentialRefresh{
					Strategy: openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL,
					TokenUrl: "https://issuer.example.com/oauth/token", Scopes: []string{"service.read"},
					RefreshBefore: durationpb.New(DefaultRefreshBefore),
				},
			},
			{
				Name: "billing_token", EnvVars: []string{"BILLING_TOKEN"},
				Refresh: &openshell.ProviderCredentialRefresh{
					Strategy: openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL,
					TokenUrl: "https://issuer.example.com/oauth/token", Scopes: []string{"billing.read"},
					RefreshBefore: durationpb.New(DefaultRefreshBefore),
				},
			},
			{Name: "static_pat", EnvVars: []string{"STATIC_PAT"}},
		},
		Annotations: map[string]string{
			credentialAnnotation("api_token", "kind"):                 KindPrivateJWTRefresh,
			credentialAnnotation("api_token", "private_key_ref"):      "hcv:secret/data/keys/api#private_key",
			credentialAnnotation("api_token", "access_token_ref"):     "hcv:secret/data/tokens/api#access_token",
			credentialAnnotation("api_token", "client_id"):            "api-client",
			credentialAnnotation("billing_token", "kind"):             KindPrivateJWTRefresh,
			credentialAnnotation("billing_token", "private_key_ref"):  "hcv:secret/data/keys/billing#private_key",
			credentialAnnotation("billing_token", "access_token_ref"): "hcv:secret/data/tokens/billing#access_token",
			credentialAnnotation("billing_token", "client_id"):        "billing-client",
		},
	}
}

func TestParseContractsProtoCloneIndependent(t *testing.T) {
	base := testProfile()
	clone := proto.Clone(base).(*openshell.ProviderProfile)
	clone.Credentials[0].Refresh.TokenUrl = "https://other.example.com/token"
	contracts, _ := ParseContracts(base)
	if contracts[0].TokenEndpoint != "https://issuer.example.com/token" {
		t.Fatal("clone mutated base")
	}
}

func TestRejectRemovedFilesAndStaticHCVSources(t *testing.T) {
	for _, source := range []string{"files", "static"} {
		profile := testProfile()
		name := profile.Credentials[0].GetName()
		profile.Annotations[credentialAnnotation(name, "source")] = source
		contracts, rejected := ParseContracts(profile)
		if len(contracts) != 0 || len(rejected) == 0 {
			t.Fatal("removed non-Broker HCV source accepted")
		}
		if _, err := NewController([]Registration{testRegistration(source)}, nil, &fakeControllerReader{}, nil, nil, nil); err == nil {
			t.Fatal("non-Broker registration accepted")
		}
	}
}

func TestPrivateKeyTransforms(t *testing.T) {
	for _, selector := range []string{"private_key", "base64(private_key)", "base64url(private_key)"} {
		p := testProfile()
		p.Annotations[credentialAnnotation("access_token", "private_key_ref")] = "hcv:secret/data/keys#" + selector
		if _, rejected := ParseContracts(p); len(rejected) != 0 {
			t.Fatal(rejected)
		}
	}
	for _, selector := range []string{"base64(private_key", "base64(base64(private_key))", "hex(private_key)", "base64()", "{{.Data.data.private_key}}", "base64(../key)"} {
		p := testProfile()
		p.Annotations[credentialAnnotation("access_token", "private_key_ref")] = "hcv:secret/data/keys#" + selector
		if _, rejected := ParseContracts(p); len(rejected) == 0 {
			t.Fatal("invalid transform accepted")
		}
	}
	for _, selector := range []string{"private_key", "base64(private_key)", "base64url(private_key)"} {
		p := testProfile()
		p.Annotations[credentialAnnotation("access_token", "private_key_ref")] = "hcv:secret/data/keys#" + selector
		p.Annotations[credentialAnnotation("access_token", "access_token_ref")] = "hcv:secret/data/keys#private_key"
		if _, rejected := ParseContracts(p); len(rejected) == 0 {
			t.Fatal("source/output alias accepted")
		}
	}
	p := testProfile()
	p.Annotations[credentialAnnotation("access_token", "access_token_ref")] = "hcv:secret/data/output#base64(token)"
	if _, rejected := ParseContracts(p); len(rejected) == 0 {
		t.Fatal("output transform accepted")
	}
}

func TestParseContractsRejectsRetiredSourceCadence(t *testing.T) {
	profile := testProfile()
	profile.Annotations[credentialAnnotation("access_token", "source_poll_interval")] = "60s"
	contracts, rejected := ParseContracts(profile)
	if len(contracts) != 0 || len(rejected) != 1 || !strings.Contains(rejected[0].Error(), "source_poll_interval") {
		t.Fatalf("retired cadence accepted: %v %v", contracts, rejected)
	}
}
