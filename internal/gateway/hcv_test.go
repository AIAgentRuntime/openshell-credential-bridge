package gateway

import (
	"context"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
	"testing"
)

func TestHCVHintOfficialWireIsMetadataOnly(t *testing.T) {
	fake := baseFake()
	client, close := startFakeGateway(t, fake)
	defer close()
	generation, err := NewHCVGeneration()
	if err != nil {
		t.Fatal(err)
	}
	previous := fake.provider.Metadata.ResourceVersion
	if err := client.PublishHCVHint(context.Background(), fakeTarget(), previous, generation); err != nil {
		t.Fatal(err)
	}
	if len(fake.updates) != 1 {
		t.Fatal("missing update")
	}
	req := fake.updates[0]
	p := req.GetProvider()
	if req.GetWorkspaceScope().GetWorkspace() != fakeTarget().Workspace || req.GetRequestId() != strings.TrimPrefix(generation, "hcv:") || len(req.GetRequestId()) != 36 {
		t.Fatal("scope/UUID mismatch")
	}
	if p.GetMetadata().GetId() != fakeTarget().ProviderID || p.GetMetadata().GetResourceVersion() != previous {
		t.Fatal("identity/CAS lost")
	}
	if len(p.GetCredentials()) != 0 || len(p.GetCredentialHandles()) != 0 || len(p.GetCredentialExpirationTimes()) != 0 || len(req.GetCredentialExpirationTimes()) != 0 || len(req.GetClearCredentialExpirationKeys()) != 0 || p.GetType() != "" || len(p.GetConfig()) != 1 || p.GetConfig()[HCVGenerationConfig] != generation {
		t.Fatal("metadata-only contract violated")
	}
	// Accepted state may have no active targets; it is still not APPLIED proof.
	if err := client.PublishHCVHint(context.Background(), fakeTarget(), previous, generation); err != nil {
		t.Fatal("accepted intent not recognized", err)
	}
	if len(fake.updates) != 1 {
		t.Fatal("accepted intent reissued")
	}
	if len(fake.authValues) != 0 {
		t.Fatal("unexpected auth header")
	}
}
func TestHCVHintDoesNotAdvanceCASOrRetryNewIntent(t *testing.T) {
	fake := baseFake()
	fake.abortedOnce = true
	client, close := startFakeGateway(t, fake)
	defer close()
	generation, err := NewHCVGeneration()
	if err != nil {
		t.Fatal(err)
	}
	previous := fake.provider.Metadata.ResourceVersion
	if err := client.PublishHCVHint(t.Context(), fakeTarget(), previous, generation); status.Code(err) != codes.Aborted {
		t.Fatal(err)
	}
	if len(fake.updates) != 1 {
		t.Fatal("CAS auto-retried")
	}
	fake.provider.Metadata.ResourceVersion++
	if err := client.PublishHCVHint(t.Context(), fakeTarget(), previous, generation); status.Code(err) != codes.Aborted {
		t.Fatal(err)
	}
	if len(fake.updates) != 1 {
		t.Fatal("stale CAS sent")
	}
}
func TestHCVDiscoveryUsesNamedWorkspaceOnly(t *testing.T) {
	fake := baseFake()
	client, close := startFakeGateway(t, fake)
	defer close()
	if _, _, err := client.ListWorkspaceProviders(t.Context(), "tenant-a", "opaque"); err != nil {
		t.Fatal(err)
	}
	req := fake.listRequests[0]
	if req.GetWorkspaceScope().GetWorkspace() != "tenant-a" || req.GetWorkspaceScope().GetAllWorkspaces() != nil || req.GetPageToken() != "opaque" {
		t.Fatal("discovery scope widened")
	}
	if _, _, err := client.ListWorkspaceProviders(t.Context(), "", ""); err == nil {
		t.Fatal("empty scope accepted")
	}
}
