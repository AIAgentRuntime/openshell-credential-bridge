package active

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	credentials "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/protobuf/proto"
)

type hookedStore struct {
	storage.ObjectStore
	afterPut     func()
	afterGet     func(context.Context)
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
	obj, err := s.ObjectStore.Get(ctx, key)
	if s.afterGet != nil {
		s.afterGet(ctx)
	}
	return obj, err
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

func TestUnrelatedWriteDoesNotRereadStorageDuringResolve(t *testing.T) {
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
	if storeErr != nil || resolveErr != nil || len(f.c.hints) != 1 || store.nextGetError == nil {
		t.Fatalf("store=%v resolve=%v hints=%d", storeErr, resolveErr, len(f.c.hints))
	}
	store.nextGetError = nil
	f.c.Reconcile(ctx)
	f.r.value = "rotated"
	f.c.Reconcile(ctx)
	if len(f.g.mutations) != 3 {
		t.Fatalf("got %d publications, want bootstrap, baseline and rotation", len(f.g.mutations))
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

// Pause the selected Resolve after it has read storage, before it can report
// its observation. Concurrent RPCs still use the normal store and driver.
func pauseStoredRead(t *testing.T, store *hookedStore, ctx context.Context, nth int) (<-chan struct{}, func()) {
	t.Helper()
	paused, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	store.afterGet = func(readCtx context.Context) {
		if readCtx != ctx {
			return
		}
		nth--
		if nth == 0 {
			close(paused)
			<-release
		}
	}
	return paused, unblock
}

func TestLateResolveOfRetiredHandlePreservesReplacement(t *testing.T) {
	for _, retireFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("retireBeforeOldResolveCompletes=%t", retireFirst), func(t *testing.T) {
			store := &hookedStore{}
			f := newFixtureWithStore(t, 0, store)
			f.resolve(t)
			f.c.Reconcile(t.Context())
			old := f.request
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			paused, unblock := pauseStoredRead(t, store, ctx, 1)
			done := make(chan error, 1)
			go func() {
				_, err := f.d.ResolveCredentials(ctx, &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{old}})
				done <- err
			}()
			select {
			case <-paused:
			case <-time.After(3 * time.Second):
				t.Fatal("old Resolve did not reach storage")
			}
			newRef := "hcv:secret/data/replacement#token"
			stored, err := f.d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{
				Workspace: old.Workspace, ProviderId: old.ProviderId, Provider: old.Provider, CredentialKey: old.CredentialKey,
				ObjectId: "replacement", Value: newRef,
			})
			if err != nil {
				t.Fatal(err)
			}
			f.request = proto.Clone(old).(*credentials.ResolveCredentialRequest)
			f.request.Handle = stored.Handle
			f.resolve(t)
			retire := func() {
				_, err := f.d.DeleteCredential(t.Context(), &credentials.DeleteCredentialRequest{
					Workspace: old.Workspace, ProviderId: old.ProviderId, Provider: old.Provider,
					CredentialKey: old.CredentialKey, Handle: old.Handle,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if retireFirst {
				retire()
			}
			unblock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if !retireFirst {
				retire()
			}
			if len(f.c.hints) != 1 {
				t.Fatalf("got %d surviving observations, want 1", len(f.c.hints))
			}
			for _, h := range f.c.hints {
				if h.observation.Reference != newRef || len(h.alternates) != 0 {
					t.Fatal("replacement was not the sole surviving handle")
				}
			}
			f.c.Reconcile(t.Context())
			f.r.value = "rotated"
			f.c.Reconcile(t.Context())
			f.c.Reconcile(t.Context())
			if len(f.g.mutations) != 3 {
				t.Fatalf("got %d publications, want initial, replacement and rotation", len(f.g.mutations))
			}
		})
	}
}

func TestSlowBackgroundStorageReadDoesNotDelayOtherWorkspaceWrite(t *testing.T) {
	store := &hookedStore{}
	f := newFixtureWithStore(t, 0, store)
	f.resolve(t)
	req := &credentials.StoreCredentialRequest{Workspace: "team-b", Provider: "other", ProviderId: "other", CredentialKey: "OTHER", Value: "one"}
	stored, err := f.d.StoreCredential(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	paused, unblock := pauseStoredRead(t, store, ctx, 2)
	done := make(chan error, 1)
	for _, h := range f.c.hints {
		go func() {
			_, err := f.d.ReadObservedHCV(ctx, h.observation)
			done <- err
		}()
	}
	select {
	case <-paused:
	case <-time.After(3 * time.Second):
		t.Fatal("background read did not reach its second storage lookup")
	}
	req.ExistingHandle, req.Value = stored.Handle, "two"
	write := make(chan error, 1)
	go func() {
		_, err := f.d.StoreCredential(t.Context(), req)
		write <- err
	}()
	select {
	case err := <-write:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("unrelated write waited for background storage")
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
