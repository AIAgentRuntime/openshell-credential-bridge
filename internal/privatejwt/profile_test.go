package privatejwt

import (
	"strings"
	"testing"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/protobuf/proto"
)

func TestParseContractRejectsUnknownAndNonStaticProfiles(t *testing.T) {
	base := testProfile()
	tests := []struct {
		name string
		edit func(*openshell.ProviderProfile)
		want string
	}{
		{"unknown-annotation", func(profile *openshell.ProviderProfile) {
			profile.Annotations[AnnotationPrefix+"secret"] = "no"
		}, "unknown Bridge profile annotation"},
		{"duplicate-credential", func(profile *openshell.ProviderProfile) {
			profile.Credentials = append(profile.Credentials, &openshell.ProviderProfileCredential{EnvVars: []string{"ACCESS_TOKEN"}})
		}, "multiple credentials"},
		{"refresh-owned", func(profile *openshell.ProviderProfile) {
			profile.Credentials[0].Refresh = &openshell.ProviderCredentialRefresh{}
		}, "Gateway-refresh-owned"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := proto.Clone(base).(*openshell.ProviderProfile)
			tt.edit(profile)
			_, err := ParseContract(profile)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestParseContractRequiresManagementAnnotations(t *testing.T) {
	profile := testProfile()
	delete(profile.Annotations, annotationRegistrationID)
	if _, err := ParseContract(profile); err == nil || !strings.Contains(err.Error(), "registration_id") {
		t.Fatalf("error = %v, want registration_id validation", err)
	}
}
