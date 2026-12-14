package privatejwt

import (
	"errors"
	"strings"
	"testing"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/protobuf/proto"
)

func TestParseContractIgnoresUnknownAnnotationsAndRequiresKind(t *testing.T) {
	base := testProfile()
	tests := []struct {
		name string
		edit func(*openshell.ProviderProfile)
		want string
		skip bool
	}{
		{"unrelated-annotation", func(profile *openshell.ProviderProfile) {
			profile.Annotations[AnnotationPrefix+"extra"] = "ok"
		}, "", false},
		{"missing-kind", func(profile *openshell.ProviderProfile) {
			delete(profile.Annotations, annotationKind)
		}, "", true},
		{"other-kind", func(profile *openshell.ProviderProfile) {
			profile.Annotations[annotationKind] = "other"
		}, "", true},
		{"duplicate-credential", func(profile *openshell.ProviderProfile) {
			profile.Credentials = append(profile.Credentials, &openshell.ProviderProfileCredential{EnvVars: []string{"ACCESS_TOKEN"}})
		}, "multiple credentials", false},
		{"refresh-owned", func(profile *openshell.ProviderProfile) {
			profile.Credentials[0].Refresh = &openshell.ProviderCredentialRefresh{}
		}, "Gateway-refresh-owned", false},
		{"missing-endpoint", func(profile *openshell.ProviderProfile) {
			delete(profile.Annotations, annotationTokenEndpoint)
		}, "token_endpoint", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := proto.Clone(base).(*openshell.ProviderProfile)
			tt.edit(profile)
			contract, err := ParseContract(profile)
			if tt.skip {
				if !errors.Is(err, ErrNotManaged) {
					t.Fatalf("error = %v, want ErrNotManaged", err)
				}
				return
			}
			if tt.want == "" {
				if err != nil {
					t.Fatalf("error = %v", err)
				}
				if contract.TokenEndpoint == "" {
					t.Fatal("expected parsed contract")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestParseContractDefaultsAudienceToTokenEndpoint(t *testing.T) {
	profile := testProfile()
	contract, err := ParseContract(profile)
	if err != nil {
		t.Fatal(err)
	}
	if contract.Audience != contract.TokenEndpoint {
		t.Fatalf("audience = %q, want token endpoint default", contract.Audience)
	}
}
