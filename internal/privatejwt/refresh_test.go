package privatejwt

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
)

type refreshMinterFunc func(context.Context, string) (Token, error)

func (f refreshMinterFunc) Mint(ctx context.Context, key string) (Token, error) { return f(ctx, key) }

type refreshFixture struct {
	c     *Controller
	g     *fakeControllerGateway
	clock atomic.Int64
	calls atomic.Int64
	fail  atomic.Bool
}

func newRefreshFixture(t *testing.T, ttl, lead time.Duration, siblings int) *refreshFixture {
	t.Helper()
	f := &refreshFixture{g: &fakeControllerGateway{profile: testProfile()}}
	f.clock.Store(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	f.g.profile.Credentials[0].Refresh.RefreshBefore = durationpb.New(lead)
	for i := 0; i < siblings; i++ {
		f.g.providers = append(f.g.providers, testProvider(fmt.Sprint(i), fmt.Sprint("provider-", i)))
	}
	var err error
	f.c, err = NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Second, Gateway: f.g}}, &fakeControllerReader{values: []string{"unchanged-key"}}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.c.now = func() time.Time { return time.Unix(0, f.clock.Load()).UTC() }
	f.c.retryJitter = func(d time.Duration) time.Duration { return d }
	f.c.minterFactory = func(Contract) (Minter, error) {
		return refreshMinterFunc(func(context.Context, string) (Token, error) {
			n := f.calls.Add(1)
			if f.fail.Load() {
				return Token{}, errors.New("temporary fixture failure")
			}
			return Token{AccessToken: fmt.Sprint("token-", n), ExpiresAt: f.c.now().Add(ttl)}, nil
		}), nil
	}
	f.reconcile()
	return f
}

func (f *refreshFixture) reconcile()              { f.c.reconcileWorkspace(context.Background(), f.c.workspaces[0]) }
func (f *refreshFixture) advance(d time.Duration) { f.clock.Add(int64(d)) }
func (f *refreshFixture) state() instance {
	f.c.stateMu.Lock()
	defer f.c.stateMu.Unlock()
	return *f.c.instances[instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}]
}

func TestControllerRefreshUnchangedKeyInclusiveLeadBoundary(t *testing.T) {
	f := newRefreshFixture(t, 30*time.Second, 10*time.Second, 2)
	f.advance(20*time.Second - time.Nanosecond)
	f.reconcile()
	if f.calls.Load() != 1 || len(f.g.updates) != 2 {
		t.Fatalf("before lead calls/publications=%d/%d, want 1/2", f.calls.Load(), len(f.g.updates))
	}
	f.advance(time.Nanosecond)
	f.reconcile()
	if f.calls.Load() != 2 || len(f.g.updates) != 4 {
		t.Fatalf("inclusive boundary calls/publications=%d/%d, want 2/4", f.calls.Load(), len(f.g.updates))
	}
	if !f.g.expiries[2].After(f.g.expiries[0]) || !f.g.expiries[2].Equal(f.g.expiries[3]) {
		t.Fatal("both registered siblings must publish the same new expiry")
	}
	f.reconcile()
	if f.calls.Load() != 2 || len(f.g.updates) != 4 {
		t.Fatal("a successful generation must be deduplicated")
	}
}

func TestControllerRefreshFailureRetainsUsableTokenAndRetries(t *testing.T) {
	f := newRefreshFixture(t, 30*time.Second, 10*time.Second, 1)
	old := f.state()
	f.fail.Store(true)
	f.advance(20 * time.Second)
	f.reconcile()
	failed := f.state()
	if failed.tokenDigest != old.tokenDigest || !failed.expiresAt.Equal(old.expiresAt) || failed.publishedTokenDigest != old.publishedTokenDigest || len(f.g.updates) != 1 {
		t.Fatal("failed proactive exchange changed the last usable generation")
	}
	if got := registeredToken(t, f.c, "0", "provider-0", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "token-1" {
		t.Fatal("registry did not retain the valid old token")
	}
	value, err := f.c.ensureToken(context.Background(), instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}, false, "memory_resolve")
	if err != nil || value.Token != "token-1" || !value.ExpiresAt.Equal(old.expiresAt) || !f.state().retryAt.Equal(failed.retryAt) {
		t.Fatal("valid memory fallback changed the old expiry or cleared refresh backoff")
	}
	f.advance(time.Second - time.Nanosecond)
	f.reconcile()
	if f.calls.Load() != 2 {
		t.Fatal("retry ignored backoff")
	}
	f.advance(time.Nanosecond)
	f.reconcile()
	if f.calls.Load() != 3 || !f.state().retryAt.Equal(f.c.now().Add(2*time.Second)) {
		t.Fatal("retry must be bounded and back off")
	}
	f.fail.Store(false)
	f.advance(2 * time.Second)
	f.reconcile()
	if f.calls.Load() != 4 || len(f.g.updates) != 2 || !f.state().retryAt.IsZero() {
		t.Fatal("successful pre-expiry retry did not publish and clear backoff")
	}
}

func TestControllerRefreshFailureDoesNotExtendTrueExpiry(t *testing.T) {
	f := newRefreshFixture(t, 30*time.Second, 10*time.Second, 1)
	old := f.state()
	f.fail.Store(true)
	f.advance(20 * time.Second)
	f.reconcile()
	f.advance(10 * time.Second)
	// Exercise the registry's cold/expired refresh callback at the fake-clock
	// boundary; the registry's own clock/expiry behavior has separate tests.
	value, err := f.c.ensureToken(context.Background(), instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}, false, "memory_resolve")
	if err == nil || value.Token != "" || !f.state().expiresAt.Equal(old.expiresAt) || len(f.g.updates) != 1 {
		t.Fatal("expired refresh failure served or extended the old token")
	}
}

func TestControllerRefreshPublicationRetryDoesNotRemint(t *testing.T) {
	for _, noDelivery := range []bool{false, true} {
		t.Run(fmt.Sprint("no-delivery-", noDelivery), func(t *testing.T) {
			f := newRefreshFixture(t, 30*time.Second, 29*time.Second, 1)
			if noDelivery {
				f.g.noDelivery = 1
			} else {
				f.g.failPublishes = 1
			}
			f.advance(time.Second)
			f.reconcile()
			if f.calls.Load() != 2 || !f.state().pendingPublish {
				t.Fatal("successful exchange must retain its pending generation")
			}
			f.advance(2 * time.Second) // Even the new token's lead is now due.
			f.reconcile()
			if f.calls.Load() != 2 || f.state().pendingPublish || len(f.g.updates) != 2 {
				t.Fatal("publication retry reminted or failed to publish the retained generation")
			}
		})
	}
}

func TestControllerRefreshConcurrentCallersAndOverlappingLead(t *testing.T) {
	f := newRefreshFixture(t, 4*time.Second, 10*time.Second, 2)
	if f.calls.Load() != 1 || len(f.g.updates) != 2 {
		t.Fatal("overlapping lead immediately reminted for a sibling")
	}
	f.advance(2 * time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.c.ensureToken(context.Background(), instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}, true, "reconcile")
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if f.calls.Load() != 2 {
		t.Fatalf("waiting callers reminted %d times, want one new shared output", f.calls.Load()-1)
	}
	f.reconcile()
	if f.calls.Load() != 2 || len(f.g.updates) != 4 {
		t.Fatal("siblings did not publish the same overlapping-lead generation")
	}
}

func TestControllerRefreshMinimalLifetimeDoesNotLoopAtSameInstant(t *testing.T) {
	f := newRefreshFixture(t, time.Nanosecond, time.Second, 2)
	f.reconcile()
	if f.calls.Load() != 1 || len(f.g.updates) != 2 {
		t.Fatal("a positive minimal lifetime must not be immediately due again")
	}
	f.advance(time.Nanosecond)
	f.reconcile()
	if f.calls.Load() != 2 || len(f.g.updates) != 4 {
		t.Fatal("true expiry must still refresh and publish to both siblings")
	}
}

func TestControllerRefreshSameTokenPublishesRenewedExpiry(t *testing.T) {
	f := newRefreshFixture(t, 30*time.Second, 10*time.Second, 2)
	old := f.state()
	f.c.minterFactory = func(Contract) (Minter, error) {
		return refreshMinterFunc(func(context.Context, string) (Token, error) {
			f.calls.Add(1)
			return Token{AccessToken: "token-1", ExpiresAt: f.c.now().Add(30 * time.Second)}, nil
		}), nil
	}
	f.advance(20 * time.Second)
	f.reconcile()
	renewed := f.state()
	if f.calls.Load() != 2 || len(f.g.updates) != 4 || renewed.tokenDigest != old.tokenDigest || !renewed.publishedExpiresAt.After(old.publishedExpiresAt) {
		t.Fatal("same token with a renewed expiry must publish new metadata to both siblings")
	}
	if !f.g.expiries[2].Equal(f.g.expiries[3]) {
		t.Fatal("renewed expiry differs between siblings")
	}
	f.reconcile()
	if f.calls.Load() != 2 || len(f.g.updates) != 4 {
		t.Fatal("identical token and expiry must remain deduplicated")
	}
}

func TestControllerRefreshSameTokenAndExpiryDoesNotRepublish(t *testing.T) {
	f := newRefreshFixture(t, 30*time.Second, 10*time.Second, 2)
	expiry := f.state().expiresAt
	f.c.minterFactory = func(Contract) (Minter, error) {
		return refreshMinterFunc(func(context.Context, string) (Token, error) {
			f.calls.Add(1)
			return Token{AccessToken: "token-1", ExpiresAt: expiry}, nil
		}), nil
	}
	f.advance(20 * time.Second)
	f.reconcile()
	f.reconcile()
	if f.calls.Load() != 2 || len(f.g.updates) != 2 || !f.state().publishedExpiresAt.Equal(expiry) {
		t.Fatal("unchanged token and expiry caused duplicate publication or immediate remint")
	}
}

func TestControllerWarmTokenSkipsFailingKeySourceUntilDue(t *testing.T) {
	f := newRefreshFixture(t, 30*time.Second, 10*time.Second, 1)
	reads := 0
	f.c.reader = refreshReaderFunc(func(context.Context, string, string, string) (string, error) {
		reads++
		return "", errors.New("fixture permission denied")
	})
	old := f.state()
	f.advance(20*time.Second - time.Nanosecond)
	f.reconcile()
	if reads != 0 || f.calls.Load() != 1 {
		t.Fatal("warm token touched key source")
	}
	f.advance(time.Nanosecond)
	f.reconcile()
	if reads != 1 || f.calls.Load() != 1 || len(f.g.updates) != 1 || !f.state().expiresAt.Equal(old.expiresAt) {
		t.Fatal("failed due key read exchanged or published")
	}
	f.advance(10 * time.Second)
	value, err := f.c.ensureToken(t.Context(), instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}, false, "memory_resolve")
	if err == nil || value.Token != "" || len(f.g.updates) != 1 {
		t.Fatal("expired key failure served or published token")
	}
}

type refreshReaderFunc func(context.Context, string, string, string) (string, error)

func (f refreshReaderFunc) Read(ctx context.Context, workspace, source, reference string) (string, error) {
	return f(ctx, workspace, source, reference)
}
