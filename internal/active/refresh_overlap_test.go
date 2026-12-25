package active

import (
	"context"
	"errors"
	"testing"
	"time"

	credentials "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type hookedStore struct {
	storage.ObjectStore
	afterPut     func()
	nextGetError error
}

func (s *hookedStore) Put(ctx context.Context, write storage.Write) error {
	if err := s.ObjectStore.Put(ctx, write); err != nil {
		return err
	}
	if s.afterPut != nil {
		s.afterPut()
	}
	return nil
}

func (s *hookedStore) Get(ctx context.Context, key storage.Key) (storage.Object, error) {
	if err := s.nextGetError; err != nil {
		s.nextGetError = nil
		return storage.Object{}, err
	}
	return s.ObjectStore.Get(ctx, key)
}

func TestIneligibleObservationsDuringDiscoveryDoNotStarveSibling(t *testing.T) {
	c, g, r, observations := batchFixture(2)
	stable, ordinary := observations[0].Owner.CredentialKey, observations[1].Owner.CredentialKey
	g.profile.Credentials[0].EnvVars = []string{stable}
	g.profile.Credentials = append(g.profile.Credentials, &pb.ProviderProfileCredential{
		Name: "request-only", EnvVars: []string{ordinary},
	})
	c.Reconcile(t.Context())
	r.values[stable] = "rotated"
	g.afterGet = func() { c.ObserveHCV(observations[1:]) }
	for range 5 {
		c.Reconcile(t.Context())
	}
	if r.reads[stable] != 6 || r.reads[ordinary] != 0 || len(g.mutations) != 2 {
		t.Fatalf("reads=%v publications=%d, want five sibling checks and one rotation", r.reads, len(g.mutations))
	}
}

func TestStoreRetainsObservationOfCommittedVersion(t *testing.T) {
	store := &hookedStore{}
	f := newFixtureWithStore(t, 0, store)
	f.resolve(t)
	f.c.Reconcile(t.Context())
	store.afterPut = func() { f.resolve(t) }
	_, err := f.d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{
		Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN",
		ExistingHandle: f.request.Handle, Value: "hcv:secret/data/replacement#token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.c.hints) != 1 {
		t.Fatal("Store cleared the observation registered after commit")
	}
	for _, h := range f.c.hints {
		if h.observation.ResourceVersion != 2 {
			t.Fatalf("retained version %d, want 2", h.observation.ResourceVersion)
		}
	}
	f.c.Reconcile(t.Context())
	f.r.value = "rotated"
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 3 {
		t.Fatalf("got %d publications, want initial, replacement and rotation", len(f.g.mutations))
	}
}

func TestTransientRevalidationFailsResolveAndRetryRestoresRefresh(t *testing.T) {
	store := &hookedStore{}
	f := newFixtureWithStore(t, 0, store)
	ctx := t.Context()
	f.c.Reconcile(ctx)
	other := &credentials.StoreCredentialRequest{Workspace: "team-b", ProviderId: "other", Provider: "other", CredentialKey: "OTHER", Value: "one"}
	stored, err := f.d.StoreCredential(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	f.r.started, f.r.release = started, release
	done := make(chan error, 1)
	go func() {
		_, err := f.d.ResolveCredentials(ctx, &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{f.request}})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("Vault read did not start")
	}
	other.ExistingHandle, other.Value = stored.Handle, "two"
	_, storeErr := f.d.StoreCredential(ctx, other)
	store.nextGetError = storage.ErrUnavailable
	close(release)
	resolveErr := <-done
	if storeErr != nil || status.Code(resolveErr) != codes.Unavailable || len(f.c.hints) != 0 {
		t.Fatalf("store=%v resolve=%v hints=%d", storeErr, resolveErr, len(f.c.hints))
	}
	f.resolve(t)
	f.c.Reconcile(ctx)
	f.r.value = "rotated"
	f.c.Reconcile(ctx)
	if len(f.g.mutations) != 3 {
		t.Fatalf("got %d publications, want bootstrap, retried baseline and rotation", len(f.g.mutations))
	}
}

func TestResolveDivergingFromPublicationTriggersOneCorrection(t *testing.T) {
	for _, when := range []string{"during publication", "after acknowledgement", "lost response"} {
		t.Run(when, func(t *testing.T) {
			f := newFixtureWithStore(t, 0, nil)
			f.resolve(t)
			f.c.Reconcile(t.Context())
			f.r.value = "B"
			var delivered string
			resolveIntermediate := func() {
				f.r.value = "C"
				delivered = f.resolve(t)
			}
			if when == "lost response" {
				f.g.acceptOnError = true
				f.g.updateErr = errors.New("lost response")
			}
			if when != "after acknowledgement" {
				f.g.hook = resolveIntermediate
			}
			f.c.Reconcile(t.Context())
			if when == "after acknowledgement" {
				resolveIntermediate()
			}
			if delivered != "C" || len(f.g.mutations) != 2 {
				t.Fatal("Gateway did not resolve the intermediate value")
			}
			f.r.value = "B"
			f.g.updateErr = nil
			f.g.hook = func() { delivered = f.resolve(t) }
			f.c.Reconcile(t.Context())
			f.c.Reconcile(t.Context())
			if delivered != "B" || len(f.g.mutations) != 3 || f.g.mutations[1].generation == f.g.mutations[2].generation {
				t.Fatalf("delivered=%s publications=%d, want one new corrective marker", delivered, len(f.g.mutations))
			}
		})
	}
}
