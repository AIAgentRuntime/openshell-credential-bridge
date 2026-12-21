package gateway

import (
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"testing"
)

func TestActivePublicationCASAndNonsecretGeneration(t *testing.T) {
	fake := baseFake()
	client, close := startFakeGateway(t, fake)
	defer close()
	b := &pb.ActiveCredentialBinding{Workspace: "isolated", ProviderId: "provider-id", Provider: "provider-name", CredentialKey: "ACCESS_TOKEN", ProviderResourceVersion: 7}
	if err := client.PublishActiveGeneration(t.Context(), b, "hcv:fixture-generation"); err != nil {
		t.Fatal(err)
	}
	if len(fake.updates) != 1 {
		t.Fatal("missing publication")
	}
	p := fake.updates[0].GetProvider()
	if len(p.GetCredentials()) != 0 || len(p.GetCredentialHandles()) != 0 || p.GetConfig()["openshell.ai/credential-bridge.hcv_generation"] != "hcv:fixture-generation" {
		t.Fatal("publication exposed credential or omitted generation")
	}
	if err := client.PublishActiveGeneration(t.Context(), b, "hcv:fixture-generation"); err == nil {
		t.Fatal("stale revision confirmed by generation alone")
	}
	b.ProviderResourceVersion = 8
	if err := client.PublishActiveGeneration(t.Context(), b, "hcv:fixture-generation"); err != nil {
		t.Fatal("current revision confirmation failed", err)
	}
	if len(fake.updates) != 1 {
		t.Fatal("duplicate publication")
	}
	b.ProviderResourceVersion = 7
	if err := client.PublishActiveGeneration(t.Context(), b, "hcv:new"); err == nil {
		t.Fatal("stale CAS accepted")
	}
	b.ProviderResourceVersion = 8
	b.ProviderId = "recreated"
	if err := client.PublishActiveGeneration(t.Context(), b, "hcv:new"); err == nil {
		t.Fatal("recreated provider accepted")
	}
}

func TestActivePublicationRejectsProviderNameMismatch(t *testing.T) {
	fake := baseFake()
	fake.provider.Metadata.Name = "other-name"
	client, close := startFakeGateway(t, fake)
	defer close()
	b := &pb.ActiveCredentialBinding{Workspace: "isolated", ProviderId: "provider-id", Provider: "provider-name", CredentialKey: "ACCESS_TOKEN", ProviderResourceVersion: 7}
	if err := client.PublishActiveGeneration(t.Context(), b, "hcv:fixture"); err == nil {
		t.Fatal("mismatched provider name accepted")
	}
	if len(fake.updates) != 0 {
		t.Fatal("mismatched provider name mutated")
	}
}
