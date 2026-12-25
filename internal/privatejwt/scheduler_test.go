package privatejwt

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestSchedulerShortTTLDoesNotWaitForProviderDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeControllerGateway{profile: testProfile(), providers: []*datamodel.Provider{testProvider("0", "provider-0"), testProvider("1", "provider-1")}}
		// Lead exceeds lifetime: half-lifetime overlap protection is still required.
		g.profile.Credentials[0].Refresh.RefreshBefore = durationpb.New(60 * time.Second)
		reader := &fakeControllerReader{values: []string{"old-key", "rotated-key"}}
		c, err := NewControllerWithGateway(g, reader, "vault", nil, nil, tokenregistry.New())
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int64
		var fail atomic.Bool
		c.retryJitter = func(d time.Duration) time.Duration { return d }
		c.minterFactory = func(Contract) (Minter, error) {
			return refreshMinterFunc(func(context.Context, string) (Token, error) {
				calls.Add(1)
				if fail.Load() {
					return Token{}, errors.New("fixture issuer unavailable")
				}
				return Token{AccessToken: "token", ExpiresAt: time.Now().Add(4 * time.Second)}, nil
			}), nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		listsNow := func() int { g.mu.Lock(); defer g.mu.Unlock(); return g.listCalls }
		updates := func() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.updates) }
		reads := func() int { reader.mu.Lock(); defer reader.mu.Unlock(); return reader.calls }
		lists := listsNow()
		if calls.Load() != 1 || reads() != 1 || updates() != 2 {
			t.Fatal("cold siblings did not share one mint")
		}
		time.Sleep(2*time.Second - time.Nanosecond)
		synctest.Wait()
		if calls.Load() != 1 || reads() != 1 {
			t.Fatal("warm token reread or exchanged before deadline")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if calls.Load() != 2 || reads() != 2 || updates() != 4 || listsNow() != lists {
			t.Fatalf("deadline waited for discovery: mint/read/update/list=%d/%d/%d/%d", calls.Load(), reads(), updates(), listsNow())
		}
		c.stateMu.Lock()
		state := *c.instances[instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}]
		c.stateMu.Unlock()
		if state.sourceDigest != digest("rotated-key") {
			t.Fatal("due refresh did not use rotated key")
		}
		fail.Store(true)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		failedCalls := calls.Load()
		if !state.expiresAt.Equal(time.Now().Add(2*time.Second)) || updates() != 4 {
			t.Fatal("failure changed usable generation")
		}
		time.Sleep(time.Second - time.Nanosecond)
		synctest.Wait()
		if calls.Load() != failedCalls {
			t.Fatal("scheduler ignored retry backoff")
		}
		fail.Store(false)
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if calls.Load() != failedCalls+1 || updates() != 6 {
			t.Fatal("deadline retry did not recover before hard expiry")
		}
	})
}

func TestSchedulerLazyMintWakesPublicationBeforeDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeControllerGateway{profile: testProfile(), providers: []*datamodel.Provider{testProvider("0", "provider-0")}}
		c, err := NewControllerWithGateway(g, &fakeControllerReader{values: []string{"key"}}, "vault", nil, nil, tokenregistry.New())
		if err != nil {
			t.Fatal(err)
		}
		var fail atomic.Bool
		fail.Store(true)
		var calls atomic.Int64
		c.minterFactory = func(Contract) (Minter, error) {
			return refreshMinterFunc(func(context.Context, string) (Token, error) {
				calls.Add(1)
				if fail.Load() {
					return Token{}, errors.New("fixture failure")
				}
				return Token{AccessToken: "lazy-token", ExpiresAt: time.Now().Add(4 * time.Second)}, nil
			}), nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		synctest.Wait()
		listsNow := func() int { g.mu.Lock(); defer g.mu.Unlock(); return g.listCalls }
		updates := func() int { g.mu.Lock(); defer g.mu.Unlock(); return len(g.updates) }
		lists := listsNow()
		if updates() != 0 {
			t.Fatal("missing token was published")
		}
		fail.Store(false)
		v, matched, err := c.tokens.Lookup(t.Context(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "0", Provider: "provider-0", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token")
		if err != nil || !matched || v.Token != "lazy-token" {
			t.Fatal("cold matched binding did not lazy mint", err)
		}
		synctest.Wait()
		if calls.Load() != 2 || updates() != 1 || listsNow() != lists {
			t.Fatal("lazy mint did not wake existing scheduler")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls.Load() != 3 || updates() != 2 {
			t.Fatal("lazy token short deadline was missed")
		}
	})
}

func TestSchedulerDeadlineIncludesPublicationRetryAndHardExpiry(t *testing.T) {
	f := newRefreshFixture(t, 4*time.Second, time.Second, 1)
	now := f.c.now()
	if got := f.c.nextWorkDelay(now.Add(time.Minute), ""); got != 3*time.Second {
		t.Fatalf("deadline=%s", got)
	}
	key := instanceKey{workspace: "team-a", providerID: "0", credentialKey: "access_token"}
	f.c.stateMu.Lock()
	f.c.instances[key].pendingPublish = true
	f.c.instances[key].retryAt = now.Add(2 * time.Second)
	f.c.stateMu.Unlock()
	if got := f.c.nextWorkDelay(now.Add(time.Minute), ""); got != 2*time.Second {
		t.Fatal("publication retry gated by discovery", got)
	}
	f.advance(2 * time.Second)
	if got := f.c.nextWorkDelay(now.Add(time.Minute), ""); got != time.Millisecond {
		t.Fatal("due retry not scheduled", got)
	}
}
