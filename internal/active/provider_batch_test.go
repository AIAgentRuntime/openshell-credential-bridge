package active

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type snapshotReader struct {
	values   map[string]string
	reads    map[string]int
	failures map[string]error
	hook     func(driver.HCVObservation)
}

func (r *snapshotReader) ReadObservedHCV(_ context.Context, o driver.HCVObservation) (string, error) {
	key := o.Owner.CredentialKey
	r.reads[key]++
	if r.hook != nil {
		r.hook(o)
	}
	return r.values[key], r.failures[key]
}
func batchFixture(n int) (*Controller, *fakeGateway, *snapshotReader, []driver.ResolvedHCV) {
	keys := make([]string, n)
	observations := make([]driver.ResolvedHCV, n)
	g := &fakeGateway{provider: &model.Provider{Metadata: &model.ObjectMeta{Id: "uid", Name: "provider", Workspace: "team-a", ResourceVersion: 1}, Type: "profile", Credentials: map[string]string{}}}
	r := &snapshotReader{values: map[string]string{}, reads: map[string]int{}, failures: map[string]error{}}
	for i := range n {
		key := fmt.Sprintf("KEY_%05d", i)
		keys[i] = key
		g.provider.Credentials[key] = "REDACTED"
		r.values[key] = "A"
		observations[i] = driver.ResolvedHCV{HCVObservation: driver.HCVObservation{Key: storage.Key{ObjectType: storage.TypeReference, ID: key}, Owner: storage.Owner{Workspace: "team-a", ProviderID: "uid", Provider: "provider", CredentialKey: key}, ResourceVersion: 1, Reference: "hcv:secret/data/fixture#" + key}, ValueDigest: sha256.Sum256([]byte("A"))}
	}
	g.profile = &pb.ProviderProfile{Id: "profile", Credentials: []*pb.ProviderProfileCredential{{Name: "ordinary", EnvVars: keys, StablePlaceholder: true}}}
	c := &Controller{Gateway: g, Driver: r, Workspaces: []string{"team-a"}, Interval: time.Second}
	c.ObserveHCV(observations)
	return c, g, r, observations
}

func TestProviderReadSnapshotBeforeSingleCAS(t *testing.T) {
	c, g, r, _ := batchFixture(2)
	g.hook = func() {
		for key := range r.values {
			if r.reads[key] != 1 {
				t.Errorf("CAS preceded full prewarm: %s reads=%d", key, r.reads[key])
			}
		}
	}
	c.Reconcile(t.Context())
	if len(g.mutations) != 1 {
		t.Fatalf("initial snapshot published %d times", len(g.mutations))
	}
	g.hook = nil
	c.Reconcile(t.Context())
	if len(g.mutations) != 1 {
		t.Fatal("initial CAS failed to confirm all successful keys")
	}
	for _, changed := range []int{2, 1, 0} {
		for i := range changed {
			key := fmt.Sprintf("KEY_%05d", i)
			r.values[key] += "B"
		}
		before := len(g.mutations)
		c.Reconcile(t.Context())
		want := before
		if changed > 0 {
			want++
		}
		if len(g.mutations) != want {
			t.Fatalf("%d changed keys: got %d mutations want %d", changed, len(g.mutations), want)
		}
		c.Reconcile(t.Context())
		if len(g.mutations) != want {
			t.Fatal("successful snapshot lost a baseline or change")
		}
	}
}
func TestProviderPartialFailureDoesNotConfirmAnyBaseline(t *testing.T) {
	c, g, r, _ := batchFixture(2)
	c.Reconcile(t.Context())
	for k := range r.values {
		r.values[k] = "B"
	}
	r.failures["KEY_00001"] = errors.New("fixture failure")
	c.Reconcile(t.Context())
	if len(g.mutations) != 1 {
		t.Fatal("partial successful prewarm published")
	}
	delete(r.failures, "KEY_00001")
	c.Reconcile(t.Context())
	c.Reconcile(t.Context())
	if len(g.mutations) != 2 {
		t.Fatal("partial failure swallowed changes or duplicated delivery")
	}
}
func TestProviderPendingSnapshotRetryAndLaterChanges(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprint(accepted), func(t *testing.T) {
			c, g, r, _ := batchFixture(2)
			g.updateErr = status.Error(codes.Unavailable, "lost")
			g.acceptOnError = accepted
			c.Reconcile(t.Context())
			first := g.mutations[0]
			g.updateErr = nil
			c.Reconcile(t.Context())
			if accepted {
				if len(g.mutations) != 1 {
					t.Fatal("accepted complete snapshot repeated")
				}
			} else if len(g.mutations) != 2 || g.mutations[1] != first {
				t.Fatal("pending retry changed UUID/RV/generation")
			}
			n := len(g.mutations)
			r.values["KEY_00001"] = "B"
			c.Reconcile(t.Context())
			c.Reconcile(t.Context())
			if len(g.mutations) != n+1 {
				t.Fatal("sibling change lost after pending acknowledgement")
			}
		})
	}
}
func TestProviderPendingABARequiresNewWholeSnapshot(t *testing.T) {
	c, g, r, _ := batchFixture(2)
	c.Reconcile(t.Context())
	r.values["KEY_00000"] = "B"
	g.updateErr = status.Error(codes.Unavailable, "lost")
	c.Reconcile(t.Context())
	old := g.mutations[len(g.mutations)-1]
	r.values["KEY_00000"] = "A"
	g.updateErr = nil
	c.Reconcile(t.Context())
	last := g.mutations[len(g.mutations)-1]
	if last.generation == old.generation {
		t.Fatal("ABA reused uncertain obsolete generation")
	}
	n := len(g.mutations)
	c.Reconcile(t.Context())
	if len(g.mutations) != n {
		t.Fatal("ABA snapshot repeated")
	}
}
func TestProviderSnapshotInvalidationAndRebindDoNotConfirmSiblings(t *testing.T) {
	for _, during := range []string{"read", "publish"} {
		t.Run(during, func(t *testing.T) {
			c, g, r, observations := batchFixture(2)
			c.Reconcile(t.Context())
			for k := range r.values {
				r.values[k] = "B"
			}
			invalidate := func() {
				c.InvalidateHCV(observations[0].Key, observations[0].ResourceVersion)
				observations[0].ResourceVersion++
				c.ObserveHCV(observations[:1])
			}
			if during == "read" {
				r.hook = func(o driver.HCVObservation) {
					if o.Owner.CredentialKey == "KEY_00001" {
						invalidate()
					}
				}
			} else {
				g.hook = invalidate
			}
			c.Reconcile(t.Context())
			n := len(g.mutations)
			if during == "read" && n != 1 {
				t.Fatal("invalidated read snapshot published")
			}
			r.hook = nil
			g.hook = nil
			c.Reconcile(t.Context())
			c.Reconcile(t.Context())
			if len(g.mutations) != n+1 {
				t.Fatal("invalidated/rebound snapshot confirmed sibling baseline or looped")
			}
		})
	}
}
func TestObservationBeyondTwentyThousandIsRefreshedAndCleaned(t *testing.T) {
	const count = 20001
	c, g, r, observations := batchFixture(count)
	if len(c.hints) != count {
		t.Fatalf("admitted %d observations want %d", len(c.hints), count)
	}
	c.Reconcile(t.Context())
	last := observations[count-1]
	key := last.Owner.CredentialKey
	if r.reads[key] != 1 || len(g.mutations) != 1 {
		t.Fatal("new observation beyond old cap was not tracked/prewarmed")
	}
	r.values[key] = "B"
	c.Reconcile(t.Context())
	c.Reconcile(t.Context())
	if r.reads[key] != 3 || len(g.mutations) != 2 {
		t.Fatal("beyond-cap change did not publish once")
	}
	c.InvalidateHCV(last.Key, last.ResourceVersion)
	if len(c.hints) != count-1 {
		t.Fatal("beyond-cap lifecycle cleanup failed")
	}
	g.provider = nil
	c.Reconcile(t.Context())
	if len(c.hints) != 0 || len(c.providers) != 0 {
		t.Fatal("complete removal did not clean observer state")
	}
}

type largeListGateway struct {
	*fakeGateway
	listing []*model.Provider
}

func (g largeListGateway) ListWorkspaceProviders(context.Context, string, string) ([]*model.Provider, string, error) {
	return g.listing, "", nil
}
func TestCompleteProviderListingHasNoEntryCap(t *testing.T) {
	const count = 20001
	g := largeListGateway{listing: make([]*model.Provider, count)}
	for i := range count {
		g.listing[i] = &model.Provider{Metadata: &model.ObjectMeta{Id: fmt.Sprint(i), Name: fmt.Sprint(i), Workspace: "team-a"}}
	}
	c := &Controller{Gateway: g}
	got, complete := c.list(t.Context(), "team-a")
	if !complete || len(got) != count {
		t.Fatalf("complete listing truncated at %d: %v", len(got), complete)
	}
}

func TestProviderInvalidatedPendingCannotSwallowSiblingABA(t *testing.T) {
	for _, when := range []string{"during-publication", "after-lost-response"} {
		t.Run(when, func(t *testing.T) {
			c, g, r, o := batchFixture(2)
			c.Reconcile(t.Context())
			for k := range r.values {
				r.values[k] = "B"
			}
			g.updateErr = status.Error(codes.Unavailable, "lost")
			g.acceptOnError = true
			if when == "during-publication" {
				g.hook = func() { c.InvalidateHCV(o[0].Key, o[0].ResourceVersion) }
			}
			c.Reconcile(t.Context())
			g.hook = nil
			if when == "after-lost-response" {
				c.InvalidateHCV(o[0].Key, o[0].ResourceVersion)
			}
			r.values["KEY_00001"] = "A"
			g.updateErr = nil
			n := len(g.mutations)
			c.Reconcile(t.Context())
			c.Reconcile(t.Context())
			if len(g.mutations) != n+1 {
				t.Fatal("invalidated uncertain publication swallowed remaining sibling ABA")
			}
		})
	}
}
func TestNewSiblingDuringFreshReadDefersWholeSnapshot(t *testing.T) {
	c, g, r, o := batchFixture(3)
	c.InvalidateHCV(o[2].Key, o[2].ResourceVersion)
	r.hook = func(observation driver.HCVObservation) {
		if observation.Owner.CredentialKey == "KEY_00001" {
			c.ObserveHCV(o[2:])
		}
	}
	c.Reconcile(t.Context())
	if len(g.mutations) != 0 {
		t.Fatal("partial snapshot published while new sibling appeared")
	}
	r.hook = nil
	c.Reconcile(t.Context())
	c.Reconcile(t.Context())
	if len(g.mutations) != 1 || r.reads["KEY_00002"] != 2 {
		t.Fatal("new sibling did not join next complete snapshot")
	}
}

func TestDeletedObservationsRetireProviderPendingBeforeRead(t *testing.T) {
	for _, remaining := range []int{0, 1} {
		t.Run(fmt.Sprint(remaining), func(t *testing.T) {
			c, g, r, o := batchFixture(2)
			c.Reconcile(t.Context())
			for k := range r.values {
				r.values[k] = "B"
			}
			g.updateErr = status.Error(codes.Unavailable, "lost")
			c.Reconcile(t.Context())
			for i := remaining; i < len(o); i++ {
				c.InvalidateHCV(o[i].Key, o[i].ResourceVersion)
			}
			if remaining > 0 {
				r.failures[o[0].Owner.CredentialKey] = errors.New("fixture denied")
			}
			c.Reconcile(t.Context())
			if c.providers[providerKey("team-a", "uid")].pending != nil {
				t.Fatal("retired observation retained by pending snapshot")
			}
			if len(c.hints) != remaining || len(g.mutations) != 2 {
				t.Fatal("retirement generated a new cold marker or stale mutation")
			}
		})
	}
}

func TestRemovedProviderKeyDoesNotBlockSibling(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(fmt.Sprintf("pending=%t", pending), func(t *testing.T) {
			c, g, r, _ := batchFixture(2)
			c.Reconcile(t.Context())
			if pending {
				g.updateErr = errors.New("uncertain")
				r.values["KEY_00000"] = "B"
				c.Reconcile(t.Context())
				g.updateErr = nil
			}
			before, reads := len(g.mutations), r.reads["KEY_00000"]
			delete(g.provider.Credentials, "KEY_00000")
			g.provider.Metadata.ResourceVersion++
			r.failures["KEY_00000"] = errors.New("gone")
			r.values["KEY_00001"] = "B"
			for range 3 {
				c.Reconcile(t.Context())
			}
			if len(g.mutations) != before+1 || len(c.hints) != 1 || r.reads["KEY_00000"] != reads || g.mutations[before].generation == g.mutations[before-1].generation {
				t.Errorf("mutations=%d reads=%v", len(g.mutations), r.reads)
			}
		})
	}
}

func TestProviderSnapshotPreservesNewObservation(t *testing.T) {
	c, g, r, observations := batchFixture(2)
	second := observations[1]
	key := second.Owner.CredentialKey
	delete(g.provider.Credentials, key)
	c.InvalidateHCV(second.Key, second.ResourceVersion)
	c.Reconcile(t.Context())

	// Resolve observes the new key after GetProvider captured the old membership.
	g.afterGet = func() {
		g.afterGet = nil
		g.provider.Credentials[key] = "REDACTED"
		g.provider.Metadata.ResourceVersion++
		c.ObserveHCV(observations[1:])
	}
	c.Reconcile(t.Context())
	if c.hints[second.Owner] == nil || len(g.mutations) != 1 {
		t.Fatalf("stale Provider snapshot: hints=%d publications=%d", len(c.hints), len(g.mutations))
	}
	c.Reconcile(t.Context())
	r.values[key] = "rotated"
	c.Reconcile(t.Context())
	c.Reconcile(t.Context())
	if r.reads[key] < 3 || len(g.mutations) != 3 {
		t.Fatalf("new credential rotation: reads=%d publications=%d", r.reads[key], len(g.mutations))
	}
}
