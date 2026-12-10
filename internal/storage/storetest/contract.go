// Package storetest exercises the ObjectStore contract against a real backend.
package storetest

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
)

// Run requires a fresh, empty store per subtest. The factory owns cleanup.
func Run(t *testing.T, newStore func(*testing.T) storage.ObjectStore) {
	t.Helper()
	t.Run("conditional lifecycle", func(t *testing.T) {
		ctx := t.Context()
		store := newStore(t)
		original := fixture()
		key := original.Key
		create := storage.Condition{MustCreate: true}
		one := uint64(1)
		atOne := storage.Condition{ExpectedResourceVersion: &one}
		put := func(object storage.Object, condition storage.Condition) error {
			return store.Put(ctx, storage.Write{Object: object, Condition: condition})
		}

		_, err := store.Get(ctx, key)
		wantError(t, err, storage.ErrNotFound)
		wantError(t, put(original, atOne), storage.ErrConflict)
		wantError(t, store.Delete(ctx, key, one), nil)
		for _, invalid := range []storage.Condition{{}, {MustCreate: true, ExpectedResourceVersion: &one}} {
			if err := put(original, invalid); err == nil {
				t.Fatal("invalid write condition succeeded")
			}
		}
		_, err = store.Get(ctx, key)
		wantError(t, err, storage.ErrNotFound)

		wantError(t, put(original, create), nil)
		wantObject(t, store, original, 1)

		next := original
		next.Payload = []byte("updated payload")
		wantError(t, put(next, create), storage.ErrAlreadyExists)
		wrongOwner := next
		wrongOwner.Owner.ObjectID += "-different"
		wantError(t, put(wrongOwner, atOne), storage.ErrConflict)
		wantObject(t, store, original, 1)

		reference := original
		reference.ObjectType = storage.TypeReference
		reference.Payload = []byte("reference metadata")
		wantError(t, put(reference, create), nil)
		wantError(t, put(next, atOne), nil)
		wantError(t, put(original, atOne), storage.ErrConflict)
		wantError(t, store.Delete(ctx, key, one), storage.ErrConflict)
		wantObject(t, store, next, 2)

		wantError(t, store.Delete(ctx, key, 2), nil)
		wantError(t, store.Delete(ctx, key, 2), nil)
		_, err = store.Get(ctx, key)
		wantError(t, err, storage.ErrNotFound)
		wantObject(t, store, reference, 1)
	})

	t.Run("concurrent writers at one version", func(t *testing.T) {
		ctx := t.Context()
		store := newStore(t)
		original := fixture()
		wantError(t, store.Put(ctx, storage.Write{Object: original, Condition: storage.Condition{MustCreate: true}}), nil)

		const writers = 8
		version := uint64(1)
		start := make(chan struct{})
		type attempt struct {
			object storage.Object
			err    error
		}
		results := make(chan attempt)
		for i := range writers {
			go func() {
				<-start
				object := original
				object.Payload = []byte(strconv.Itoa(i))
				err := store.Put(ctx, storage.Write{
					Object:    object,
					Condition: storage.Condition{ExpectedResourceVersion: &version},
				})
				results <- attempt{object: object, err: err}
			}()
		}
		close(start)
		var winner storage.Object
		wins := 0
		for range writers {
			result := <-results
			switch {
			case result.err == nil:
				wins++
				winner = result.object
			case !errors.Is(result.err, storage.ErrConflict):
				t.Errorf("concurrent write = %v, want success or conflict", result.err)
			}
		}
		if wins != 1 {
			t.Fatalf("concurrent writes succeeded %d times, want exactly one", wins)
		}
		wantObject(t, store, winner, 2)
	})
}

func fixture() storage.Object {
	return storage.Object{
		Key: storage.Key{ObjectType: storage.TypeManaged, ID: "opaque'key"},
		Owner: storage.Owner{
			Workspace: "workspace", ProviderID: "provider-id", Provider: "provider",
			CredentialKey: "credential", ObjectID: "staged-object",
		},
		Payload:         []byte{0, 1, 2, 0xff},
		ResourceVersion: 42,
	}
}

func wantError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("storage operation = %v, want %v", got, want)
	}
}

func wantObject(t *testing.T, store storage.ObjectStore, want storage.Object, version uint64) {
	t.Helper()
	got, err := store.Get(t.Context(), want.Key)
	if err != nil {
		t.Fatalf("get credential object: %v", err)
	}
	if got.Key != want.Key || got.Owner != want.Owner || !bytes.Equal(got.Payload, want.Payload) || got.ResourceVersion != version {
		t.Fatalf("stored object = %+v, want key %v, owner %v, payload %x, version %d", got, want.Key, want.Owner, want.Payload, version)
	}
}
