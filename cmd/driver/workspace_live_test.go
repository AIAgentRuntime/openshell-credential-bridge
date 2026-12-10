package main

import (
	"context"
	"os"
	"testing"
	"time"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// TestLiveWorkspaceIsolation drives a running bridge configured with
// vault.auth.roles. Vault holds one policy per tenant, so the denials below come
// from Vault itself, not from the bridge.
func TestLiveWorkspaceIsolation(t *testing.T) {
	socket := os.Getenv("BRIDGE_E2E_SOCKET")
	if socket == "" {
		t.Skip("BRIDGE_E2E_SOCKET must be set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewCredentialDriverClient(conn)

	store := func(workspace, id, reference string) *pb.ResolveCredentialRequest {
		t.Helper()
		resp, err := client.StoreCredential(ctx, &pb.StoreCredentialRequest{
			Workspace: workspace, ProviderId: id, Provider: "sandbox-ssh-" + id,
			CredentialKey: "DB_PASSWORD", Value: reference, ObjectId: id,
		})
		if err != nil {
			t.Fatalf("store %s/%s: %v", workspace, id, err)
		}
		return &pb.ResolveCredentialRequest{
			RequestId: id, Workspace: workspace, ProviderId: id,
			Provider: "sandbox-ssh-" + id, CredentialKey: "DB_PASSWORD", Handle: resp.Handle,
		}
	}
	resolve := func(reqs ...*pb.ResolveCredentialRequest) (*pb.ResolveCredentialsResponse, error) {
		return client.ResolveCredentials(ctx, &pb.ResolveCredentialsRequest{Credentials: reqs})
	}

	ownA := store("tenant-a", "a-own", "hcv:secret/data/tenant-a/app#password")
	ownB := store("tenant-b", "b-own", "hcv:secret/data/tenant-b/app#password")

	// 1. Each workspace reads its own secret under its own Vault role.
	resp, err := resolve(ownA, ownB)
	if err != nil {
		t.Fatalf("resolve own secrets in one batch: %v", err)
	}
	if resp.Credentials[0].Value != "alpha-secret" || resp.Credentials[1].Value != "beta-secret" {
		t.Fatalf("wrong values: %q %q", resp.Credentials[0].Value, resp.Credentials[1].Value)
	}
	t.Logf("one batch, two identities: tenant-a=%q tenant-b=%q",
		resp.Credentials[0].Value, resp.Credentials[1].Value)

	// 2. tenant-b holds a reference to tenant-a's path. The allowlist is "*", so
	//    only Vault's own policy can refuse this.
	crossB := store("tenant-b", "b-cross", "hcv:secret/data/tenant-a/app#password")
	if _, err := resolve(crossB); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant-b reading tenant-a: want PermissionDenied, got %v", err)
	} else {
		t.Logf("tenant-b -> tenant-a path refused by Vault: %v", err)
	}

	// 3. And the reverse direction.
	crossA := store("tenant-a", "a-cross", "hcv:secret/data/tenant-b/app#password")
	if _, err := resolve(crossA); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant-a reading tenant-b: want PermissionDenied, got %v", err)
	} else {
		t.Logf("tenant-a -> tenant-b path refused by Vault: %v", err)
	}

	// 4. An unmapped workspace falls back to a role with no tenant grants.
	unmapped := store("tenant-z", "z-own", "hcv:secret/data/tenant-a/app#password")
	if _, err := resolve(unmapped); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unmapped workspace: want PermissionDenied, got %v", err)
	} else {
		t.Logf("unmapped workspace refused: %v", err)
	}

	// 5. The legitimate reads still work after the denials.
	resp, err = resolve(ownA, ownB)
	if err != nil {
		t.Fatalf("resolve after denials: %v", err)
	}
	if resp.Credentials[0].Value != "alpha-secret" || resp.Credentials[1].Value != "beta-secret" {
		t.Fatal("a denial poisoned another workspace identity")
	}
	t.Log("legitimate reads unaffected by the denials")
}
