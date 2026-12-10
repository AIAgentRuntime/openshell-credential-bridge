package driver

import (
	"context"
	"sync"
	"testing"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestManagedStagingAndCleanup(t *testing.T) {
	t.Parallel()
	d := testDriver(t, nil, true)
	ctx := t.Context()
	original := &pb.StoreCredentialRequest{
		Workspace: "tenant", ProviderId: "provider-uuid", Provider: "provider",
		CredentialKey: "ACCESS_TOKEN", ObjectId: "stage-one", Value: "committed-token",
	}
	committed, err := d.StoreCredential(ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	replacement := proto.CloneOf(original)
	replacement.ObjectId, replacement.Value = "stage-two", "staged-token"
	staged, err := d.StoreCredential(ctx, replacement)
	if err != nil {
		t.Fatal(err)
	}
	if proto.Equal(staged.Handle, committed.Handle) {
		t.Fatal("staging overwrote committed credential")
	}
	resolve := func() (*pb.ResolveCredentialsResponse, error) {
		return d.ResolveCredentials(ctx, &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{{
			RequestId: "committed", Workspace: original.Workspace, ProviderId: original.ProviderId,
			Provider: original.Provider, CredentialKey: original.CredentialKey, Handle: committed.Handle,
		}}})
	}
	replacement.ExistingHandle = committed.Handle
	if _, err := d.StoreCredential(ctx, replacement); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("changed staged object identity: %v", err)
	}
	remove := &pb.DeleteCredentialRequest{Workspace: original.Workspace, ProviderId: original.ProviderId,
		Provider: original.Provider, CredentialKey: original.CredentialKey, Handle: staged.Handle}
	for range 2 {
		if _, err := d.DeleteCredential(ctx, remove); err != nil {
			t.Fatal(err)
		}
	}
	remove.ProviderId = "other"
	if _, err := d.DeleteCredential(ctx, remove); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("delete accepted foreign owner of a missing object: %v", err)
	}
	if got, err := resolve(); err != nil || got.Credentials[0].Value != "committed-token" {
		t.Fatalf("cleanup disturbed committed object: %v", err)
	}
	update := proto.CloneOf(original)
	update.ExistingHandle, update.Value = committed.Handle, "hcv:secret/data/team/path#key"
	if _, err := d.StoreCredential(ctx, update); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("cross-backend update accepted: %v", err)
	}
	update.Value = "replacement-token"
	if got, err := d.StoreCredential(ctx, update); err != nil || !proto.Equal(got.Handle, committed.Handle) {
		t.Fatalf("same-object update failed: %v", err)
	}
	if got, err := resolve(); err != nil || got.Credentials[0].Value != update.Value {
		t.Fatalf("updated value missing: %v", err)
	}
	remove.ProviderId, remove.Handle = original.ProviderId, committed.Handle
	if _, err := d.DeleteCredential(ctx, remove); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StoreCredential(ctx, update); status.Code(err) != codes.NotFound {
		t.Fatalf("missing existing object was recreated: %v", err)
	}
}

// Both RPCs must build their update from the same persisted resource version.
type writeBarrier struct {
	storage.ObjectStore
	arrived sync.WaitGroup
}

func (b *writeBarrier) Put(ctx context.Context, w storage.Write) error {
	b.arrived.Done()
	b.arrived.Wait()
	return b.ObjectStore.Put(ctx, w)
}

func TestConcurrentStoreUsesResourceVersion(t *testing.T) {
	t.Parallel()
	d := testDriver(t, nil, true)
	existing := stored(t, d, "ACCESS_TOKEN", "original")
	barrier := &writeBarrier{ObjectStore: d.store}
	barrier.arrived.Add(2)
	d.store = barrier
	type outcome struct {
		value string
		err   error
	}
	results := make(chan outcome, 2)
	for _, value := range []string{"update-one", "update-two"} {
		go func() {
			_, err := d.StoreCredential(t.Context(), &pb.StoreCredentialRequest{Workspace: existing.Workspace,
				ProviderId: existing.ProviderId, Provider: existing.Provider, CredentialKey: existing.CredentialKey,
				Value: value, ExistingHandle: existing.Handle})
			results <- outcome{value, err}
		}()
	}
	winner := ""
	conflicts := 0
	for range 2 {
		r := <-results
		switch status.Code(r.err) {
		case codes.OK:
			winner = r.value
		case codes.Aborted:
			conflicts++
		default:
			t.Fatal(r.err)
		}
	}
	res, err := d.ResolveCredentials(t.Context(), &pb.ResolveCredentialsRequest{Credentials: []*pb.ResolveCredentialRequest{existing}})
	if err != nil || conflicts != 1 || winner == "" || res.Credentials[0].Value != winner {
		t.Fatalf("concurrent update did not preserve exactly one winner: %v", err)
	}
}
