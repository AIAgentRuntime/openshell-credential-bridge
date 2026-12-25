package active

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	credentials "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/cache"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/crypto"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/driver"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type mutation struct {
	target     gateway.Target
	revision   uint64
	generation string
}
type fakeGateway struct {
	provider      *model.Provider
	profile       *pb.ProviderProfile
	mutations     []mutation
	updateErr     error
	acceptOnError bool
	hook          func()
	afterGet      func()
	incomplete    bool
	getErr        error
}

func (g *fakeGateway) ListWorkspaceProviders(_ context.Context, ws, page string) ([]*model.Provider, string, error) {
	if g.incomplete {
		if page != "" {
			return nil, "", errors.New("page unavailable")
		}
		return []*model.Provider{proto.Clone(g.provider).(*model.Provider)}, "next", nil
	}
	if g.provider == nil {
		return nil, "", nil
	}
	return []*model.Provider{proto.Clone(g.provider).(*model.Provider)}, "", nil
}
func (g *fakeGateway) GetProvider(_ context.Context, ws, name string) (*model.Provider, error) {
	if g.getErr != nil {
		return nil, g.getErr
	}
	if g.provider == nil {
		return nil, status.Error(codes.NotFound, "gone")
	}
	p := proto.Clone(g.provider).(*model.Provider)
	if g.afterGet != nil {
		g.afterGet()
	}
	return p, nil
}
func (g *fakeGateway) GetProviderProfileAtScope(_ context.Context, ws, id string) (*pb.ProviderProfile, error) {
	return proto.Clone(g.profile).(*pb.ProviderProfile), nil
}
func (g *fakeGateway) PublishHCVHint(_ context.Context, target gateway.Target, rv uint64, generation string) error {
	g.mutations = append(g.mutations, mutation{target, rv, generation})
	if g.updateErr != nil && !g.acceptOnError {
		return g.updateErr
	}
	if g.provider.GetMetadata().GetId() != target.ProviderID || g.provider.GetMetadata().GetResourceVersion() != rv {
		return status.Error(codes.Aborted, "CAS")
	}
	g.provider.Metadata.ResourceVersion++
	if g.provider.Config == nil {
		g.provider.Config = map[string]string{}
	}
	g.provider.Config[gateway.HCVGenerationConfig] = generation
	if g.hook != nil {
		g.hook()
	}
	return g.updateErr
}

type vaultReader struct {
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	value   string
	err     error
	reads   int
}

func (r *vaultReader) Read(ctx context.Context, m, p string) (map[string]any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads++
	if r.started != nil {
		close(r.started)
		r.started = nil
		<-r.release
	}
	if r.err != nil {
		return nil, r.err
	}
	return map[string]any{"token": r.value}, ctx.Err()
}

type fixture struct {
	c       *Controller
	g       *fakeGateway
	d       *driver.Driver
	r       *vaultReader
	request *credentials.ResolveCredentialRequest
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWithStore(t, time.Hour, nil)
}

func newFixtureWithStore(t *testing.T, ttl time.Duration, hooks *hookedStore) *fixture {
	t.Helper()
	g := &fakeGateway{provider: &model.Provider{Metadata: &model.ObjectMeta{Id: "uid", Name: "provider", Workspace: "team-a", ResourceVersion: 1}, Type: "profile", Credentials: map[string]string{"TOKEN": "REDACTED"}}, profile: &pb.ProviderProfile{Id: "profile", Credentials: []*pb.ProviderProfileCredential{{Name: "token", EnvVars: []string{"TOKEN"}, StablePlaceholder: true}}}}
	c := &Controller{Gateway: g, Workspaces: []string{"team-a"}, Interval: time.Second}
	codec, err := crypto.New(make([]byte, 32), "test")
	if err != nil {
		t.Fatal(err)
	}
	db, err := gormstore.OpenMemory(t.Context(), codec.Tag("storage-key-check", "test"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	r := &vaultReader{value: "A"}
	resolver, err := cache.New(r, "", cache.Options{TTL: ttl, MaxEntries: 16})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Close)
	var store storage.ObjectStore = db
	if hooks != nil {
		hooks.ObjectStore = db
		store = hooks
	}
	d := driver.New(store, codec, driver.Options{AllowManaged: true, HCVObserver: c, BrokerResolvers: func(ws string) driver.Resolver {
		if ws == "team-a" {
			return resolver
		}
		return nil
	}})
	c.Driver = d
	stored, err := d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN", Value: "hcv:secret/data/app#token"})
	if err != nil {
		t.Fatal(err)
	}
	req := &credentials.ResolveCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN", RequestId: "r", Handle: stored.Handle}
	return &fixture{c, g, d, r, req}
}
func (f *fixture) resolve(t *testing.T) string {
	t.Helper()
	response, err := f.d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{f.request}})
	if err != nil {
		t.Fatal(err)
	}
	return response.Credentials[0].Value
}
func TestObservedRefreshWarmsSamePairTTLAndDoesNotLoop(t *testing.T) {
	f := newFixture(t)
	if got := f.resolve(t); got != "A" {
		t.Fatal(got)
	}
	// Cold observation has no trusted installed baseline: one safe initial nudge.
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 1 {
		t.Fatal("initial nudge missing")
	}
	f.g.hook = func() {
		if got := f.resolve(t); got != "B" {
			t.Errorf("Gateway reentrant Resolve got %q", got)
		}
	}
	f.r.value = "B"
	if got := f.resolve(t); got != "A" {
		t.Fatal("positive ordinary TTL not honored", got)
	}
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 2 {
		t.Fatal("changed source not nudged")
	}
	if got := f.resolve(t); got != "B" {
		t.Fatal("fresh read did not warm local pair", got)
	}
	f.c.Reconcile(t.Context())
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 2 {
		t.Fatal("same source repeatedly published")
	}
}
func TestOrdinaryResolveDoesNotCoverUnpublishedChange(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	f.c.Reconcile(t.Context())
	f.r.value = "B"
	// A strict source read and a new sandbox Resolve are not publication evidence.
	for _, h := range f.c.hints {
		if _, err := f.d.ReadObservedHCV(t.Context(), h.observation); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.resolve(t); got != "B" {
		t.Fatal(got)
	}
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 2 {
		t.Fatal("Resolve swallowed change")
	}
}
func TestColdBootstrapOnceAndNaturalResolveRecovery(t *testing.T) {
	f := newFixture(t)
	f.r.err = backend.ErrTransient
	f.g.hook = func() {
		_, _ = f.d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{f.request}})
	}
	f.c.Reconcile(t.Context())
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 1 || len(f.c.hints) != 0 {
		t.Fatal("cold failure generated repeated nonce or hint")
	}
	// Official delivery rebuild retries normal Resolve; the controller does not
	// export credentials or invent another cold nonce while waiting for it.
	f.r.err = nil
	f.resolve(t)
	f.c.Reconcile(t.Context())
	if len(f.c.hints) != 1 || len(f.g.mutations) != 2 {
		t.Fatal("successful normal rebuild did not restore observation")
	}
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 2 {
		t.Fatal("recovery loop")
	}
}
func TestDisabledAndProfileOptIn(t *testing.T) {
	for _, kind := range []string{"off", "not-stable", "refresh", "token-grant", "private-jwt", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			switch kind {
			case "off":
				f.c.Interval = 0
			case "not-stable":
				f.g.profile.Credentials[0].StablePlaceholder = false
			case "refresh":
				f.g.profile.Credentials[0].Refresh = &pb.ProviderCredentialRefresh{}
			case "token-grant":
				f.g.profile.Credentials[0].TokenGrant = &pb.ProviderCredentialTokenGrant{}
			case "private-jwt":
				f.g.profile.Annotations = map[string]string{"openshell.ai/credential-bridge/v1/credentials.token.kind": "private_jwt_refresh"}
			case "duplicate":
				f.g.profile.Credentials = append(f.g.profile.Credentials, &pb.ProviderProfileCredential{Name: "other", EnvVars: []string{"TOKEN"}})
			}
			f.resolve(t)
			f.c.Reconcile(t.Context())
			if len(f.g.mutations) != 0 {
				t.Fatal("non-opted key nudged")
			}
		})
	}
}
func TestFailedOrManagedBatchNeverRegisters(t *testing.T) {
	f := newFixture(t)
	bad := proto.Clone(f.request).(*credentials.ResolveCredentialRequest)
	bad.RequestId = "bad"
	bad.ProviderId = "wrong"
	_, err := f.d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{f.request, bad}})
	if err == nil || len(f.c.hints) != 0 {
		t.Fatal("failed batch registered")
	}
	managed, err := f.d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "M", Value: "managed"})
	if err != nil {
		t.Fatal(err)
	}
	m := proto.Clone(f.request).(*credentials.ResolveCredentialRequest)
	m.Handle = managed.Handle
	m.CredentialKey = "M"
	_, err = f.d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{m}})
	if err != nil || len(f.c.hints) != 0 {
		t.Fatal("managed registered", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = f.d.ResolveCredentials(ctx, &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{f.request}})
	if err == nil || len(f.c.hints) != 0 {
		t.Fatal("cancelled registered")
	}
}
func TestFreshFailureNeverPublishesOrAdvancesBaseline(t *testing.T) {
	for _, failure := range []error{backend.ErrTransient, backend.ErrForbidden, backend.ErrNotFound, context.Canceled} {
		t.Run(failure.Error(), func(t *testing.T) {
			f := newFixture(t)
			f.resolve(t)
			f.c.Reconcile(t.Context())
			f.r.value = "B"
			f.r.err = failure
			f.c.Reconcile(t.Context())
			if len(f.g.mutations) != 1 {
				t.Fatal("failure nudged")
			}
			f.r.err = nil
			f.c.Reconcile(t.Context())
			if len(f.g.mutations) != 2 {
				t.Fatal("failure swallowed change")
			}
		})
	}
}
func TestUncertainPublicationReusesIntentAndReconcilesAcceptance(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(map[bool]string{false: "not-accepted", true: "accepted"}[accepted], func(t *testing.T) {
			f := newFixture(t)
			f.resolve(t)
			f.g.updateErr = status.Error(codes.Unavailable, "lost")
			f.g.acceptOnError = accepted
			f.c.Reconcile(t.Context())
			first := f.g.mutations[0]
			f.g.updateErr = nil
			f.c.Reconcile(t.Context())
			if accepted {
				if len(f.g.mutations) != 1 {
					t.Fatal("accepted intent replayed unnecessarily")
				}
			} else {
				if len(f.g.mutations) != 2 || f.g.mutations[1] != first {
					t.Fatal("retry changed RV/id/generation")
				}
			}
			f.c.Reconcile(t.Context())
			if len(f.g.mutations) > 2 {
				t.Fatal("retry loop")
			}
		})
	}
}
func TestUncertainSourceReturnsToBaselineStillNudges(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	f.c.Reconcile(t.Context())
	f.r.value = "B"
	f.g.updateErr = status.Error(codes.Unavailable, "lost")
	f.c.Reconcile(t.Context())
	old := f.g.mutations[1]
	f.r.value = "A"
	f.g.updateErr = nil
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 3 || f.g.mutations[2].generation == old.generation {
		t.Fatal("A-B-A reused obsolete intent")
	}
}
func TestStoreDeleteAndProviderRebindInvalidate(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	var old driver.HCVObservation
	for _, h := range f.c.hints {
		old = h.observation
	}
	_, err := f.d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN", Value: "hcv:secret/data/other#token", ExistingHandle: f.request.Handle})
	if err != nil || len(f.c.hints) != 0 {
		t.Fatal("Store did not invalidate", err)
	}
	if _, err := f.d.ReadObservedHCV(t.Context(), old); status.Code(err) != codes.Aborted {
		t.Fatal("old observation read after replacement", err)
	}
	f.resolve(t)
	_, err = f.d.DeleteCredential(t.Context(), &credentials.DeleteCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN", Handle: f.request.Handle})
	if err != nil || len(f.c.hints) != 0 {
		t.Fatal("Delete did not invalidate", err)
	}
	f.c.ObserveHCV([]driver.ResolvedHCV{{HCVObservation: old}})
	f.g.provider.Metadata.Id = "new-uid"
	f.c.Reconcile(t.Context())
	if len(f.c.hints) != 0 {
		t.Fatal("recreated owner retained old hint")
	}
}
func TestPartialListingDoesNotPruneOrRead(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	reads := f.r.reads
	f.g.incomplete = true
	f.c.Reconcile(t.Context())
	if len(f.c.hints) != 1 || len(f.g.mutations) != 0 || f.r.reads != reads {
		t.Fatal("incomplete listing used as inventory")
	}
}
func TestStaleHintOnlyNudgesCurrentGatewayBinding(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	f.c.Reconcile(t.Context())
	// Simulate Gateway rebinding to an inline/other-driver B while an old A
	// observation remains. The hint cannot pass any value/reference to Gateway.
	current := "B"
	var delivered string
	f.g.provider.Metadata.ResourceVersion++
	f.g.hook = func() { delivered = current }
	f.r.value = "changed-old-source"
	f.c.Reconcile(t.Context())
	if delivered != "B" {
		t.Fatal("stale observation replaced current value")
	}
}
func TestCurrentMetadataFailurePreventsVaultRead(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	reads := f.r.reads
	f.g.getErr = status.Error(codes.PermissionDenied, "denied")
	f.c.Reconcile(t.Context())
	if f.r.reads != reads || len(f.g.mutations) != 0 {
		t.Fatal("failed identity check read Vault")
	}
}
func TestInFlightFreshInvalidationDoesNotPublishOrRefill(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	f.c.Reconcile(t.Context())
	f.r.value = "B"
	started := make(chan struct{})
	release := make(chan struct{})
	f.r.started = started
	f.r.release = release
	done := make(chan struct{})
	go func() { f.c.Reconcile(t.Context()); close(done) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("fresh not started")
	}
	_, err := f.d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN", Value: "hcv:secret/data/new#token", ExistingHandle: f.request.Handle})
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("fresh invalidation deadlocked")
	}
	if len(f.g.mutations) != 1 || len(f.c.hints) != 0 {
		t.Fatal("obsolete fresh completed publication")
	}
	if got := f.resolve(t); got != "B" {
		t.Fatal(got)
	}
}
func TestMemoryTokenOutputNeverRegistersOrdinaryHint(t *testing.T) {
	f := newFixture(t)
	registry := tokenregistry.New()
	// Construct the same real Driver with the memory registry while retaining its
	// existing encrypted handle store through a second fixture-specific setup.
	codec, err := crypto.New(make([]byte, 32), "test")
	if err != nil {
		t.Fatal(err)
	}
	db, err := gormstore.OpenMemory(t.Context(), codec.Tag("storage-key-check", "test"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	d := driver.New(db, codec, driver.Options{HCVObserver: f.c, MemoryTokens: registry, BrokerResolvers: func(string) driver.Resolver { return tokenOnlyResolver{} }})
	locator := "hcv:secret/data/output#token"
	stored, err := d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "TOKEN", Value: locator})
	if err != nil {
		t.Fatal(err)
	}
	owner := tokenregistry.Owner{Workspace: "team-a", ProviderID: "uid", Provider: "provider", CredentialKey: "TOKEN"}
	if err := registry.Register(owner, "profile", "fp", locator, func(context.Context) (tokenregistry.Value, error) {
		return tokenregistry.Value{Token: "minted", ExpiresAt: time.Now().Add(time.Minute)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	request := proto.Clone(f.request).(*credentials.ResolveCredentialRequest)
	request.Handle = stored.Handle
	response, err := d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{request}})
	if err != nil || response.GetCredentials()[0].Value != "minted" || len(f.c.hints) != 0 {
		t.Fatal("memory output observed", err)
	}
}

type tokenOnlyResolver struct{}

func (tokenOnlyResolver) Resolve(context.Context, []backend.Reference) ([]string, error) {
	panic("memory output reached Vault")
}
func (tokenOnlyResolver) Forget(backend.Reference) {}
func TestPendingIntentRetiredOnProfileAndKeyChange(t *testing.T) {
	f := newFixture(t)
	f.resolve(t)
	f.g.updateErr = status.Error(codes.Unavailable, "lost")
	f.c.Reconcile(t.Context())
	old := f.g.mutations[0]
	f.g.profile.ResourceVersion++
	f.g.updateErr = nil
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 2 || f.g.mutations[1].generation == old.generation {
		t.Fatal("old profile intent replayed")
	}
	f.g.profile.Credentials[0].EnvVars = []string{"OTHER"}
	f.c.Reconcile(t.Context())
	if len(f.c.hints) != 0 || len(f.g.mutations) != 2 {
		t.Fatal("removed key retained")
	}
}

func TestPartiallyReadBatchNeverRegisters(t *testing.T) {
	f := newFixture(t)
	good := f.request
	stored, err := f.d.StoreCredential(t.Context(), &credentials.StoreCredentialRequest{Workspace: "team-a", ProviderId: "uid", Provider: "provider", CredentialKey: "BAD", Value: "hcv:secret/data/app#missing"})
	if err != nil {
		t.Fatal(err)
	}
	bad := proto.Clone(good).(*credentials.ResolveCredentialRequest)
	bad.CredentialKey = "BAD"
	bad.Handle = stored.Handle
	bad.RequestId = "bad"
	_, err = f.d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{good, bad}})
	if err == nil || f.r.reads == 0 || len(f.c.hints) != 0 {
		t.Fatal("partial Vault result registered", err)
	}
}

func TestUnrelatedUpdateDuringResolveAndFreshRead(t *testing.T) {
	f := newFixture(t)
	f.c.Reconcile(t.Context())
	req := &credentials.StoreCredentialRequest{Workspace: "team-b", ProviderId: "other", Provider: "other", CredentialKey: "OTHER", Value: "managed"}
	s, err := f.d.StoreCredential(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.ExistingHandle = s.Handle
	overlap := func(value string, read func() error) {
		t.Helper()
		started, release := make(chan struct{}), make(chan struct{})
		f.r.started, f.r.release = started, release
		done := make(chan error, 1)
		go func() { done <- read() }()
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("Vault read did not start")
		}
		req.Value = value
		_, err := f.d.StoreCredential(t.Context(), req)
		close(release)
		if readErr := <-done; readErr != nil {
			t.Fatal(readErr)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	overlap("updated", func() error {
		_, err := f.d.ResolveCredentials(t.Context(), &credentials.ResolveCredentialsRequest{Credentials: []*credentials.ResolveCredentialRequest{f.request}})
		return err
	})
	if len(f.c.hints) != 1 {
		t.Fatal("unrelated store dropped successful observation")
	}
	f.r.value = "B"
	overlap("again", func() error { f.c.Reconcile(t.Context()); return nil })
	if len(f.g.mutations) != 2 {
		t.Fatal("unrelated store prevented fresh publication")
	}
	f.c.Reconcile(t.Context())
	if len(f.g.mutations) != 2 {
		t.Fatal("duplicate publication")
	}
}

func TestBatchRebindPreservesUnchangedObservation(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	store := &credentials.StoreCredentialRequest{
		Workspace: "team-a", ProviderId: "uid", Provider: "provider",
		CredentialKey: "OTHER", Value: "hcv:secret/data/app#token",
	}
	stored, err := f.d.StoreCredential(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	second := proto.Clone(f.request).(*credentials.ResolveCredentialRequest)
	second.Handle, second.CredentialKey, second.RequestId = stored.Handle, store.CredentialKey, "other"
	f.g.provider.Credentials[second.CredentialKey] = "REDACTED"
	f.g.profile.Credentials[0].EnvVars = append(f.g.profile.Credentials[0].EnvVars, second.CredentialKey)
	f.c.Reconcile(ctx)

	started, release := make(chan struct{}), make(chan struct{})
	f.r.started, f.r.release = started, release
	done := make(chan error, 1)
	go func() {
		_, err := f.d.ResolveCredentials(ctx, &credentials.ResolveCredentialsRequest{
			Credentials: []*credentials.ResolveCredentialRequest{second, f.request},
		})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("Vault read did not start")
	}
	store.ExistingHandle, store.Value = stored.Handle, "hcv:secret/data/moved#token"
	_, err = f.d.StoreCredential(ctx, store)
	close(release)
	if readErr := <-done; readErr != nil {
		t.Fatal(readErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(f.c.hints) != 1 {
		t.Fatalf("got %d observations, want only the unchanged credential", len(f.c.hints))
	}
	for owner := range f.c.hints {
		if owner.CredentialKey != f.request.CredentialKey {
			t.Fatal("registered the obsolete binding")
		}
	}
	f.c.Reconcile(ctx)
	f.r.value = "rotated"
	f.c.Reconcile(ctx)
	f.c.Reconcile(ctx)
	if len(f.g.mutations) != 3 {
		t.Fatalf("got %d publications, want bootstrap, baseline and rotation", len(f.g.mutations))
	}
}
