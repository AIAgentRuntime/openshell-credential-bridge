package privatejwt

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
)

func retryFixture(t *testing.T, ttl, lead time.Duration, siblings int) *refreshFixture {
	t.Helper()
	f := newRefreshFixture(t, ttl, lead, siblings)
	f.c.tokens.SetNowForTest(f.c.now)
	return f
}

func retryKey(id string) instanceKey {
	return instanceKey{workspace: "team-a", providerID: id, credentialKey: "access_token"}
}

func retryState(f *refreshFixture, id string) instance {
	f.c.stateMu.Lock()
	defer f.c.stateMu.Unlock()
	return *f.c.instances[retryKey(id)]
}

func retryOne(f *refreshFixture, id string) {
	state := retryState(f, id)
	f.c.refreshInstance(context.Background(), retryKey(id), &state)
}

func TestControllerRetryPublicationBackoffProgression(t *testing.T) {
	f := retryFixture(t, time.Minute, 10*time.Second, 1)
	f.g.failPublishes = 10
	f.advance(50 * time.Second)
	f.reconcile()
	for _, delay := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		s := f.state()
		if s.retryInterval != delay || !s.retryAt.Equal(f.c.now().Add(delay)) {
			t.Fatalf("publication backoff=%s, want %s", s.retryInterval, delay)
		}
		attempts := len(f.g.events)
		f.advance(delay - time.Nanosecond)
		f.reconcile()
		if len(f.g.events) != attempts {
			t.Fatal("publication retried before its deadline")
		}
		f.advance(time.Nanosecond)
		f.reconcile()
	}
	if f.calls.Load() != 2 {
		t.Fatal("pending publication unnecessarily reminted")
	}
	if f.state().retryInterval != 8*time.Second {
		t.Fatal("publication backoff did not continue after the 4s retry")
	}
}

func TestControllerRetrySiblingStateSurvivesReuseAndMint(t *testing.T) {
	t.Run("cache-reuse", func(t *testing.T) {
		f := retryFixture(t, time.Minute, 10*time.Second, 2)
		f.g.failPublishes = 1
		f.advance(50 * time.Second)
		retryOne(f, "0")
		before := f.state()
		if !before.pendingPublish || before.retryAt.IsZero() {
			t.Fatal("fixture did not establish pending publication")
		}
		if _, err := f.c.ensureToken(context.Background(), retryKey("1"), true, "reconcile"); err != nil {
			t.Fatal(err)
		}
		after := f.state()
		if !after.retryAt.Equal(before.retryAt) || after.retryInterval != before.retryInterval {
			t.Fatal("sibling cache reuse cleared publication backoff")
		}
	})
	t.Run("new-mint", func(t *testing.T) {
		f := retryFixture(t, 30*time.Second, 29*time.Second, 2)
		f.advance(time.Second)
		retryOne(f, "0")
		f.g.failPublishes = 1
		retryOne(f, "1")
		before := retryState(f, "1")
		f.advance(time.Second)
		retryOne(f, "0")
		after := retryState(f, "1")
		if !before.pendingPublish || !after.pendingPublish || !after.retryAt.Equal(before.retryAt) || after.retryInterval != before.retryInterval {
			t.Fatal("new mint cleared unrelated sibling publication backoff")
		}
		if f.calls.Load() != 3 || after.tokenDigest == before.tokenDigest {
			t.Fatal("fixture did not install a fresh shared token")
		}
	})
}

type retryBarrierGateway struct {
	*fakeControllerGateway
	block   atomic.Bool
	started chan struct{}
	release chan struct{}
	err     error
}

func (g *retryBarrierGateway) PublishGeneration(ctx context.Context, target gateway.Target, expiry time.Time) error {
	if g.block.CompareAndSwap(true, false) {
		close(g.started)
		<-g.release
		if g.err != nil {
			return g.err
		}
	}
	return g.fakeControllerGateway.PublishGeneration(ctx, target, expiry)
}

func TestControllerRetryOldPublicationCompletionPreservesRefresh(t *testing.T) {
	for _, failure := range []bool{false, true} {
		name := "success"
		if failure {
			name = "failure"
		}
		t.Run(name, func(t *testing.T) {
			f := retryFixture(t, 4*time.Second, time.Second, 1)
			g := &retryBarrierGateway{fakeControllerGateway: f.g, started: make(chan struct{}), release: make(chan struct{})}
			if failure {
				g.err = errors.New("controlled old publication failure")
			}
			g.block.Store(true)
			f.c.workspaces[0].Gateway = g
			var release sync.Once
			unblock := func() { release.Do(func() { close(g.release) }) }
			t.Cleanup(unblock)
			f.advance(3 * time.Second)
			done := make(chan struct{})
			go func() { f.reconcile(); close(done) }()
			<-g.started
			attempted := f.state()
			f.advance(4 * time.Second) // The in-flight generation is now expired.
			value, matched, err := f.c.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "0", Provider: "provider-0", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token")
			if err != nil || !matched || value.Token == "" || f.calls.Load() != 3 {
				t.Fatal("production registry refresh callback did not install a newer generation")
			}
			newer := f.state()
			unblock()
			<-done
			after := f.state()
			if after.tokenDigest != newer.tokenDigest || !after.expiresAt.Equal(newer.expiresAt) {
				t.Fatal("old publication completion overwrote newer token/expiry state")
			}
			if !after.pendingPublish || !after.retryAt.IsZero() || after.publishedTokenDigest == newer.tokenDigest {
				t.Fatal("old completion marked the newer generation delivered or backed it off")
			}
			if !failure && (after.publishedTokenDigest != attempted.tokenDigest || !after.publishedExpiresAt.Equal(attempted.expiresAt)) {
				t.Fatal("successful old delivery bookkeeping did not identify the attempted generation")
			}
			f.reconcile()
			after = f.state()
			if f.calls.Load() != 3 || after.pendingPublish || after.publishedTokenDigest != newer.tokenDigest || !after.publishedExpiresAt.Equal(newer.expiresAt) {
				t.Fatal("newer generation was not delivered without another mint")
			}
		})
	}
}

func TestControllerRetryDeadlineClampsToExpiryAndThenBacksOff(t *testing.T) {
	f := retryFixture(t, 30*time.Second, 10*time.Second, 1)
	old := f.state()
	f.fail.Store(true)
	f.advance(20 * time.Second)
	for i, step := range []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second} {
		f.advance(step)
		f.reconcile()
		s := f.state()
		want := f.c.now().Add(time.Second << i)
		if want.After(old.expiresAt) {
			want = old.expiresAt
		}
		if !s.retryAt.Equal(want) {
			t.Fatalf("retry crosses valid-token expiry: remaining=%s, want %s", s.retryAt.Sub(f.c.now()), want.Sub(f.c.now()))
		}
		if s.retryInterval != time.Second<<i {
			t.Fatal("expiry clamp changed the exponential interval bookkeeping")
		}
	}
	f.advance(3*time.Second - time.Nanosecond)
	owner := tokenregistry.Owner{Workspace: "team-a", ProviderID: "0", Provider: "provider-0", CredentialKey: "ACCESS_TOKEN"}
	ref := "hcv:secret/data/tokens#access_token"
	value, matched, err := f.c.tokens.Lookup(context.Background(), owner, ref)
	if err != nil || !matched || value.Token == "" || !value.ExpiresAt.Equal(old.expiresAt) {
		t.Fatal("original token/expiry was not usable immediately before expiry")
	}
	f.advance(time.Nanosecond)
	f.reconcile()
	if !f.state().retryAt.After(f.c.now()) || !f.state().expiresAt.Equal(old.expiresAt) {
		t.Fatal("at expiry, backoff must resume without a busy loop or expiry extension")
	}
	if value, matched, err = f.c.tokens.Lookup(context.Background(), owner, ref); !matched || err == nil || value.Token != "" {
		t.Fatal("production registry served the expired original token after renewal failed")
	}
	calls := f.calls.Load()
	f.reconcile()
	if f.calls.Load() != calls {
		t.Fatal("post-expiry background retry ignored its backoff")
	}
	for _, delay := range []time.Duration{16 * time.Second, 32 * time.Second, time.Minute, time.Minute} {
		if !f.state().retryAt.Equal(f.c.now().Add(delay)) {
			t.Fatalf("post-expiry backoff=%s, want %s", f.state().retryAt.Sub(f.c.now()), delay)
		}
		f.advance(delay)
		f.reconcile()
	}
}

func TestControllerRetryOldPublicationDoesNotTouchReplacement(t *testing.T) {
	for _, failure := range []bool{false, true} {
		name := "success"
		if failure {
			name = "failure"
		}
		t.Run(name, func(t *testing.T) {
			f := retryFixture(t, time.Minute, 10*time.Second, 1)
			g := &retryBarrierGateway{fakeControllerGateway: f.g, started: make(chan struct{}), release: make(chan struct{})}
			if failure {
				g.err = errors.New("controlled replaced-registration publication failure")
			}
			g.block.Store(true)
			attempt := f.state()
			attempt.workspace.Gateway = g
			done := make(chan struct{})
			go func() { f.c.publishGeneration(context.Background(), retryKey("0"), &attempt, f.c.now()); close(done) }()
			<-g.started
			// Controlled registration replacement while only the I/O completion
			// helper is in flight; it must not mutate a replacement's bookkeeping.
			replacement := f.state()
			replacement.contract.Fingerprint = "replacement-contract"
			replacement.tokenDigest = digest("replacement-output")
			replacement.expiresAt = replacement.expiresAt.Add(time.Minute)
			replacement.pendingPublish = true
			replacement.retryAt = f.c.now().Add(3 * time.Second)
			replacement.retryInterval = 4 * time.Second
			want := replacement
			f.c.stateMu.Lock()
			f.c.instances[retryKey("0")] = &replacement
			f.c.stateMu.Unlock()
			close(g.release)
			<-done
			after := f.state()
			if after.tokenDigest != want.tokenDigest || !after.expiresAt.Equal(want.expiresAt) || !after.retryAt.Equal(want.retryAt) || after.retryInterval != want.retryInterval || !after.pendingPublish {
				t.Fatal("old completion mutated replacement registration state")
			}
		})
	}
}

func TestControllerRetryUncertainSameTupleRemainsPending(t *testing.T) {
	f := retryFixture(t, time.Minute, 10*time.Second, 1)
	// A prior uncertain RPC can leave remote delivery unresolved even when
	// the desired tuple equals the last confirmed tuple. Reuse is not receipt.
	f.c.stateMu.Lock()
	f.c.instances[retryKey("0")].pendingPublish = true
	f.c.stateMu.Unlock()
	f.g.failPublishes = 1
	f.reconcile()
	before := f.state()
	if !before.pendingPublish || before.retryAt.IsZero() {
		t.Fatal("reuse or failure cleared unresolved same-tuple publication")
	}
	if _, err := f.c.ensureToken(context.Background(), retryKey("0"), false, "memory_resolve"); err != nil {
		t.Fatal(err)
	}
	if !f.state().pendingPublish || !f.state().retryAt.Equal(before.retryAt) {
		t.Fatal("memory reuse treated unresolved publication as delivered")
	}
	f.advance(time.Second)
	f.reconcile()
	if f.state().pendingPublish || !f.state().retryAt.IsZero() || f.calls.Load() != 1 || len(f.g.updates) != 2 {
		t.Fatal("same-tuple delivery was not confirmed without reminting")
	}
}
