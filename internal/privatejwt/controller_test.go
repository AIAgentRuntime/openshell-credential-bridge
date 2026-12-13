package privatejwt

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

type fakeControllerGateway struct {
	mu               sync.Mutex
	providers        []*datamodel.Provider
	profile          *openshell.ProviderProfile
	updates          []string
	events           []string
	failPublishes    int
	noDelivery       int
	noDeliveryAlways bool
	deliver          func()
}

func (f *fakeControllerGateway) ListProviders(_ context.Context, page string) ([]*datamodel.Provider, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if page == "" {
		if len(f.providers) == 1 {
			return []*datamodel.Provider{f.providers[0]}, "", nil
		}
		return []*datamodel.Provider{f.providers[0]}, "next", nil
	}
	return []*datamodel.Provider{f.providers[1]}, "", nil
}

func (f *fakeControllerGateway) GetProviderProfile(context.Context, string) (*openshell.ProviderProfile, error) {
	return f.profile, nil
}

func (f *fakeControllerGateway) Preflight(context.Context, gateway.Target) (*datamodel.Provider, error) {
	return f.providers[0], nil
}

func (f *fakeControllerGateway) PublishReference(_ context.Context, target gateway.Target, reference string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "publish:"+target.ProviderID)
	if f.failPublishes > 0 {
		f.failPublishes--
		return errors.New("fake Gateway CAS conflict")
	}
	if f.noDeliveryAlways || f.noDelivery > 0 {
		if f.noDelivery > 0 {
			f.noDelivery--
		}
		return gateway.ErrNoDelivery
	}
	f.updates = append(f.updates, reference)
	if f.deliver != nil {
		f.deliver()
	}
	return nil
}

type fakeControllerReader struct {
	mu     sync.Mutex
	values []string
	modes  []string
	calls  int
}

func (r *fakeControllerReader) Read(_ context.Context, _, sourceMode, _ string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.modes = append(r.modes, sourceMode)
	if len(r.values) == 0 {
		return "", errors.New("no fake key")
	}
	value := r.values[min(r.calls, len(r.values)-1)]
	r.calls++
	return value, nil
}

type fakeControllerWriter struct {
	mu     sync.Mutex
	values []string
	events []string
}

func (w *fakeControllerWriter) Write(_ context.Context, _, reference, value string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, "write:"+reference)
	w.values = append(w.values, value)
	return nil
}

func (w *fakeControllerWriter) latest() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.values) == 0 {
		return ""
	}
	return w.values[len(w.values)-1]
}

type fakeSandbox struct {
	value string
}

func (s *fakeSandbox) initialResolve(value string) {
	s.value = value
}

func (s *fakeSandbox) supervisorResolve(value string) {
	s.value = value
}

type fakeControllerMinter struct{}

func (fakeControllerMinter) Mint(_ context.Context, key string) (Token, error) {
	return Token{AccessToken: "access-" + key, ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

func testProfile() *openshell.ProviderProfile {
	return &openshell.ProviderProfile{
		Id: "profile",
		Annotations: map[string]string{
			annotationRegistrationID: "service-auth",
			annotationTokenEndpoint:  "https://issuer.example.com/token",
			annotationClientID:       "client",
			annotationCredentialKey:  "ACCESS_TOKEN",
		},
		Credentials: []*openshell.ProviderProfileCredential{{EnvVars: []string{"ACCESS_TOKEN"}}},
	}
}

func testProvider(id, name string) *datamodel.Provider {
	return &datamodel.Provider{Metadata: &datamodel.ObjectMeta{Id: id, Name: name, Workspace: "team-a", ResourceVersion: 3}, Type: "profile"}
}

func TestNewControllerAppliesRefreshBeforeDefault(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	controller, err := NewController([]Registration{{ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token"}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if controller.workspaces[0].RefreshBefore != defaultRefreshBefore {
		t.Fatalf("refreshBefore = %s, want %s", controller.workspaces[0].RefreshBefore, defaultRefreshBefore)
	}
}

func TestControllerUsesExplicitFilesSourceMode(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{{ID: "service-auth", SourceMode: "files", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token"}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(reader.modes) != 1 || reader.modes[0] != "files" {
		t.Fatalf("source modes = %v, want [files]", reader.modes)
	}
}

func TestControllerMutationRedeliversReferenceAndNewSandboxResolvesLatest(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a", "key-b"}}
	writer := &fakeControllerWriter{}
	oldSandbox := &fakeSandbox{}
	gatewayFake.deliver = func() {
		// Model Supervisor -> CredentialRuntime -> Bridge Resolve: only the
		// output reference is delivered through Gateway; the current value is
		// resolved after the mutation, never passed to PublishReference.
		oldSandbox.supervisorResolve(writer.latest())
	}
	controller, err := NewController([]Registration{{
		ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token",
	}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if oldSandbox.value != "access-key-a" {
		t.Fatalf("old sandbox initial value = %q, want access-key-a", oldSandbox.value)
	}

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if oldSandbox.value != "access-key-b" {
		t.Fatalf("old sandbox after mutation = %q, want access-key-b", oldSandbox.value)
	}
	newSandbox := &fakeSandbox{}
	newSandbox.initialResolve(writer.latest())
	if newSandbox.value != "access-key-b" {
		t.Fatalf("new sandbox initial value = %q, want access-key-b", newSandbox.value)
	}
	for _, reference := range gatewayFake.updates {
		if reference != "hcv:secret/data/tokens#access_token" {
			t.Fatalf("Gateway received %q, raw token crossed publication boundary", reference)
		}
	}
}

func TestControllerWritesVaultBeforeReferencePublicationAndRotates(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one"), testProvider("p2", "two")},
		profile:   testProfile(),
	}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a", "key-b", "key-b"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{{
		ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token",
	}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, logger, observe.New(logger))
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 2 || len(gatewayFake.updates) != 2 {
		t.Fatalf("first reconcile writes/updates = %d/%d, want 2/2", len(writer.values), len(gatewayFake.updates))
	}
	for _, reference := range gatewayFake.updates {
		if reference != "hcv:secret/data/tokens#access_token" {
			t.Fatalf("Gateway reference = %q, raw token crossed boundary", reference)
		}
	}
	if writer.values[0] != "access-key-a" || writer.values[1] != "access-key-a" {
		t.Fatalf("Vault values = %q, want key-a values", writer.values)
	}

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 4 || len(gatewayFake.updates) != 4 {
		t.Fatalf("rotation writes/updates = %d/%d, want 4/4", len(writer.values), len(gatewayFake.updates))
	}
	if writer.values[2] != "access-key-b" || writer.values[3] != "access-key-b" {
		t.Fatalf("rotated Vault values = %q, want key-b values", writer.values)
	}
	for i, event := range writer.events {
		if !strings.HasPrefix(event, "write:") {
			t.Fatalf("unexpected Vault event %d: %q", i, event)
		}
	}
	if !strings.Contains(strings.Join(gatewayFake.events, ","), "publish:p1") {
		t.Fatal("provider publication was not observed")
	}
	for _, secret := range []string{"key-a", "key-b", "access-key-a", "access-key-b", "PRIVATE KEY", "hcv:secret/data/keys#private_key", "hcv:secret/data/tokens#access_token", digest("key-a"), digest("access-key-a")} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("sensitive value or derived digest %q appeared in logs: %s", secret, logs.String())
		}
	}
}

func TestControllerRetriesReferenceAfterGatewayFailureWithoutRewritingVault(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile(), failPublishes: 1}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{{ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token"}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 1 || len(gatewayFake.updates) != 0 {
		t.Fatalf("after failed push writes/updates = %d/%d, want 1/0", len(writer.values), len(gatewayFake.updates))
	}
	firstNow := controller.now()
	controller.now = func() time.Time { return firstNow.Add(2 * time.Second) }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 1 || len(gatewayFake.updates) != 1 {
		t.Fatalf("after retry writes/updates = %d/%d, want 1/1", len(writer.values), len(gatewayFake.updates))
	}
	if reader.calls != 2 {
		t.Fatalf("reader calls = %d, want source fingerprint reread during pending retry", reader.calls)
	}
}

func TestControllerRetriesTransientNoDeliveryAndKeepsLastGoodState(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile(), noDelivery: 1}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{{ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token"}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	controller.stateMu.Lock()
	current := controller.instances[instanceKey{workspace: "team-a", providerID: "p1", credentialKey: "ACCESS_TOKEN"}]
	pending := current.pendingPublish
	published := current.publishedTokenDigest
	controller.stateMu.Unlock()
	if !pending || published != "" || len(writer.values) != 1 {
		t.Fatalf("after no receipt pending/writes = %v/%d, want true/1", pending, len(writer.values))
	}
	firstNow := controller.now()
	controller.now = func() time.Time { return firstNow.Add(2 * time.Second) }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 1 || len(gatewayFake.updates) != 1 {
		t.Fatalf("after transient retry writes/updates = %d/%d, want 1/1", len(writer.values), len(gatewayFake.updates))
	}
	controller.stateMu.Lock()
	current = controller.instances[instanceKey{workspace: "team-a", providerID: "p1", credentialKey: "ACCESS_TOKEN"}]
	pending = current.pendingPublish
	published = current.publishedTokenDigest
	controller.stateMu.Unlock()
	if pending || published == "" {
		t.Fatal("pending publication was not cleared after receipt")
	}
}

func TestControllerPersistentNoDeliveryStopsOnCancellation(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile(), noDeliveryAlways: true}
	reader := &fakeControllerReader{values: []string{"key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{{ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token"}}, []Workspace{{Name: "team-a", PollInterval: time.Millisecond, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { controller.Run(ctx); close(done) }()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("controller did not stop after cancellation")
	}
}

func TestControllerRemovesDeletedProviderOnSuccessfulRescan(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one"), testProvider("p2", "two")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{{ID: "service-auth", SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/keys#private_key", AccessTokenRef: "hcv:secret/data/tokens#access_token"}}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	gatewayFake.mu.Lock()
	gatewayFake.providers = gatewayFake.providers[:1]
	gatewayFake.mu.Unlock()
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	controller.stateMu.Lock()
	defer controller.stateMu.Unlock()
	if len(controller.instances) != 1 {
		t.Fatalf("instances after deletion = %d, want 1", len(controller.instances))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
