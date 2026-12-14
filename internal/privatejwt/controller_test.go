package privatejwt

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

type fakeControllerGateway struct {
	mu               sync.Mutex
	providers        []*datamodel.Provider
	profile          *openshell.ProviderProfile
	profiles         map[string]*openshell.ProviderProfile
	updates          []string
	expiries         []time.Time
	events           []string
	failPublishes    int
	noDelivery       int
	noDeliveryAlways bool
	deliver          func()
	listStarted      chan struct{}
	listRelease      chan struct{}
	listCalls        int
	listErr          error
}

func (f *fakeControllerGateway) ListProviders(ctx context.Context, page string) ([]*datamodel.Provider, string, error) {
	if f.listRelease != nil {
		if f.listStarted != nil {
			select {
			case f.listStarted <- struct{}{}:
			default:
			}
		}
		select {
		case <-f.listRelease:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	if f.listErr != nil {
		return nil, "", f.listErr
	}
	start := 0
	if page != "" {
		parsed, err := strconv.Atoi(page)
		if err != nil {
			return nil, "", err
		}
		start = parsed
	}
	if start >= len(f.providers) {
		return nil, "", nil
	}
	end := start + 1
	if end > len(f.providers) {
		end = len(f.providers)
	}
	next := ""
	if end < len(f.providers) {
		next = strconv.Itoa(end)
	}
	return f.providers[start:end], next, nil
}

func (f *fakeControllerGateway) GetProviderProfile(_ context.Context, _ string, profileID string) (*openshell.ProviderProfile, error) {
	if f.profiles != nil {
		return f.profiles[profileID], nil
	}
	return f.profile, nil
}

func (f *fakeControllerGateway) Preflight(context.Context, gateway.Target) (*datamodel.Provider, error) {
	return f.providers[0], nil
}

func (f *fakeControllerGateway) PublishGeneration(_ context.Context, target gateway.Target, expiresAt time.Time) error {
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
	f.updates = append(f.updates, target.ProviderID)
	f.expiries = append(f.expiries, expiresAt)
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
	mu         sync.Mutex
	values     []string
	references []string
	events     []string
}

func (w *fakeControllerWriter) Write(_ context.Context, _, reference, value string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, "write:"+reference)
	w.references = append(w.references, reference)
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

func registeredToken(t *testing.T, controller *Controller, providerID, provider, key, reference string) string {
	t.Helper()
	value, matched, err := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{
		Workspace: "team-a", ProviderID: providerID, Provider: provider, CredentialKey: key,
	}, reference)
	if err != nil || !matched {
		t.Fatalf("token lookup matched=%v err=%v", matched, err)
	}
	return value.Token
}

func (s *fakeSandbox) supervisorResolve(value string) {
	s.value = value
}

type fakeControllerMinter struct{}

func (fakeControllerMinter) Mint(_ context.Context, key string) (Token, error) {
	return Token{AccessToken: "access-" + key, ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

type labeledMinter struct{ label string }

func (m labeledMinter) Mint(_ context.Context, key string) (Token, error) {
	return Token{AccessToken: "access-" + key + "-" + m.label, ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

type blockingMinter struct {
	started chan struct{}
	release chan struct{}
	label   string
	once    sync.Once
}

func (m *blockingMinter) Mint(_ context.Context, key string) (Token, error) {
	m.once.Do(func() {
		close(m.started)
		<-m.release
	})
	return Token{AccessToken: "access-" + key + "-" + m.label, ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

func testProfile() *openshell.ProviderProfile {
	return testManagedProfile("profile", "ACCESS_TOKEN", "hcv:secret/data/keys#private_key", "hcv:secret/data/tokens#access_token", "https://issuer.example.com/token", "client")
}

func testManagedProfile(id, credentialKey, privateKeyRef, accessTokenRef, endpoint, clientID string) *openshell.ProviderProfile {
	name := strings.ToLower(credentialKey)
	return &openshell.ProviderProfile{
		Id: id,
		Annotations: map[string]string{
			credentialAnnotation(name, "kind"):                 KindPrivateJWTRefresh,
			credentialAnnotation(name, "private_key_ref"):      privateKeyRef,
			credentialAnnotation(name, "access_token_ref"):     accessTokenRef,
			credentialAnnotation(name, "client_id"):            clientID,
			credentialAnnotation(name, "source_poll_interval"): "1ns",
		},
		Credentials: []*openshell.ProviderProfileCredential{{
			Name: name, EnvVars: []string{credentialKey},
			Refresh: &openshell.ProviderCredentialRefresh{
				Strategy:      openshell.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL,
				TokenUrl:      endpoint,
				RefreshBefore: durationpb.New(DefaultRefreshBefore),
			},
		}},
	}
}

func testProvider(id, name string) *datamodel.Provider {
	return testProviderType(id, name, "profile")
}

func testProviderType(id, name, profileID string) *datamodel.Provider {
	return &datamodel.Provider{Metadata: &datamodel.ObjectMeta{Id: id, Name: name, Workspace: "team-a", ResourceVersion: 3}, Type: profileID}
}

func testRegistration(source string) Registration {
	return testRegistrationValues("profile", "service-auth", source, "hcv:secret/data/keys#private_key", "https://issuer.example.com/token", "client", "https://issuer.example.com/token", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token")
}

func testRegistrationValues(profileID, registrationID, source, privateKeyRef, endpoint, clientID, audience, credentialKey, accessTokenRef string) Registration {
	return Registration{
		ProfileID: profileID, ID: registrationID, SourceMode: source,
		PrivateKeyRef: privateKeyRef, AccessTokenRef: accessTokenRef,
		TokenEndpoint: endpoint, ClientID: clientID, Audience: audience,
		CredentialKey: credentialKey, AssertionTTL: DefaultAssertionTTL,
		RefreshBefore: defaultRefreshBefore, SourcePollInterval: time.Nanosecond, TokenTimeout: defaultTokenTimeout,
	}
}

func TestControllerAllWorkspaceDiscoveryDynamicLifecycleAndRestart(t *testing.T) {
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{
			{Metadata: &datamodel.ObjectMeta{Id: "a", Name: "provider-a", Workspace: "team-a", ResourceVersion: 3}, Type: "profile"},
			{Metadata: &datamodel.ObjectMeta{Id: "b", Name: "provider-b", Workspace: "team-b", ResourceVersion: 3}, Type: "profile"},
		},
		profiles: map[string]*openshell.ProviderProfile{"profile": testProfile()},
	}
	reader := &fakeControllerReader{values: []string{"key-a", "key-b"}}
	controller, err := NewControllerWithGateway(gatewayFake, time.Minute, reader, "vault", nil, nil, tokenregistry.New())
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileAllWorkspaces(context.Background())
	if gatewayFake.listCalls < 2 {
		t.Fatalf("all-workspace pagination calls = %d, want at least 2", gatewayFake.listCalls)
	}
	for _, owner := range []tokenregistry.Owner{
		{Workspace: "team-a", ProviderID: "a", Provider: "provider-a", CredentialKey: "ACCESS_TOKEN"},
		{Workspace: "team-b", ProviderID: "b", Provider: "provider-b", CredentialKey: "ACCESS_TOKEN"},
	} {
		value, matched, err := controller.tokens.Lookup(context.Background(), owner, "hcv:secret/data/tokens#access_token")
		if err != nil || !matched || value.Token == "" {
			t.Fatalf("owner %+v lookup matched=%v err=%v", owner, matched, err)
		}
	}

	gatewayFake.mu.Lock()
	gatewayFake.providers = gatewayFake.providers[:1]
	gatewayFake.mu.Unlock()
	controller.reconcileAllWorkspaces(context.Background())
	if _, matched, err := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-b", ProviderID: "b", Provider: "provider-b", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token"); matched {
		t.Fatalf("deleted workspace token remained available: matched=%v err=%v", matched, err)
	}

	restarted, err := NewControllerWithGateway(gatewayFake, time.Minute, &fakeControllerReader{values: []string{"key-restart"}}, "vault", nil, nil, tokenregistry.New())
	if err != nil {
		t.Fatal(err)
	}
	restarted.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	restarted.reconcileAllWorkspaces(context.Background())
	if _, matched, err := restarted.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "a", Provider: "provider-a", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token"); err != nil || !matched {
		t.Fatalf("restart rescan did not remint team-a token: matched=%v err=%v", matched, err)
	}
}

func TestControllerRecoversWhenGatewayBecomesAvailable(t *testing.T) {
	gatewayFake := &fakeControllerGateway{
		listErr:   status.Error(codes.Unavailable, "connection refused"),
		providers: []*datamodel.Provider{{Metadata: &datamodel.ObjectMeta{Id: "a", Name: "provider-a", Workspace: "team-a", ResourceVersion: 3}, Type: "profile"}},
		profiles:  map[string]*openshell.ProviderProfile{"profile": testProfile()},
	}
	controller, err := NewControllerWithGateway(gatewayFake, time.Hour, &fakeControllerReader{values: []string{"key-a"}}, "vault", nil, nil, tokenregistry.New())
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.retryJitter = func(time.Duration) time.Duration { return 5 * time.Millisecond }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		controller.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("controller did not stop")
		}
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		gatewayFake.mu.Lock()
		calls := gatewayFake.listCalls
		gatewayFake.mu.Unlock()
		if calls > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("controller did not retry while Gateway was unavailable")
		}
		time.Sleep(time.Millisecond)
	}
	if _, matched, _ := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "a", Provider: "provider-a", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token"); matched {
		t.Fatal("token registered before Gateway became available")
	}
	gatewayFake.mu.Lock()
	gatewayFake.listErr = nil
	gatewayFake.mu.Unlock()
	deadline = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		value, matched, err := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "a", Provider: "provider-a", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token")
		if err == nil && matched && value.Token != "" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("controller did not discover providers after Gateway became available")
}

func TestControllerControlPlaneFailuresIncrementErrorMetric(t *testing.T) {
	cases := []struct {
		name     string
		code     codes.Code
		category string
	}{
		{name: "unavailable", code: codes.Unavailable, category: "Unavailable"},
		{name: "deadline", code: codes.DeadlineExceeded, category: "DeadlineExceeded"},
		{name: "permission", code: codes.PermissionDenied, category: "PermissionDenied"},
		{name: "unauthenticated", code: codes.Unauthenticated, category: "Unauthenticated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := new(bytes.Buffer)
			logger := slog.New(slog.NewJSONHandler(logs, nil))
			obs := observe.New(nil)
			gatewayFake := &fakeControllerGateway{listErr: status.Error(tc.code, "gateway-secret-canary")}
			controller, err := NewControllerWithGateway([]Registration{testRegistration("vault")}, gatewayFake, time.Minute, &fakeControllerReader{}, logger, obs, tokenregistry.New())
			if err != nil {
				t.Fatal(err)
			}
			if err := controller.reconcileAllWorkspaces(context.Background()); err == nil {
				t.Fatal("expected control-plane failure")
			}
			rec := httptest.NewRecorder()
			obs.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			metrics := rec.Body.String()
			if !strings.Contains(metrics, `openshell_hcv_operations_total{operation="privatejwt_reconcile",result="error"} 1`) {
				t.Fatalf("error metric missing:\n%s", metrics)
			}
			if strings.Contains(metrics, "authorization") || strings.Contains(metrics, "unavailable") {
				t.Fatalf("unexpected metric labels:\n%s", metrics)
			}
			if !strings.Contains(logs.String(), `"error_category":"`+tc.category+`"`) {
				t.Fatalf("log category %q missing: %s", tc.category, logs.String())
			}
			if strings.Contains(logs.String(), "gateway-secret-canary") {
				t.Fatal("upstream error body leaked into logs")
			}
		})
	}
}

func TestNewControllerAppliesRefreshBeforeDefault(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	registration := controller.registrations[registrationKey{profileID: "profile", registrationID: "service-auth"}]
	if registration.RefreshBefore != defaultRefreshBefore {
		t.Fatalf("refreshBefore = %s, want %s", registration.RefreshBefore, defaultRefreshBefore)
	}
}

func TestControllerUsesExplicitFilesSourceMode(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{testRegistration("files")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(reader.modes) != 1 || reader.modes[0] != "files" {
		t.Fatalf("source modes = %v, want [files]", reader.modes)
	}
}

func TestControllerFilesSourceRotationUsesMemoryToken(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a", "key-b"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{testRegistration("files")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-a" {
		t.Fatalf("memory output after first exchange = %q, want access-key-a", got)
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-b" {
		t.Fatalf("memory output after rotation = %q, want access-key-b", got)
	}
	if len(writer.values) != 0 || len(gatewayFake.updates) != 2 {
		t.Fatalf("memory writes/updates = %d/%d, want 0/2", len(writer.values), len(gatewayFake.updates))
	}
}

func TestControllerMutationRedeliversGenerationAndNewSandboxResolvesLatest(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a", "key-b"}}
	writer := &fakeControllerWriter{}
	oldSandbox := &fakeSandbox{}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	gatewayFake.deliver = func() {
		oldSandbox.supervisorResolve(registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"))
	}

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if oldSandbox.value != "access-key-a" {
		t.Fatalf("old sandbox initial value = %q, want access-key-a", oldSandbox.value)
	}

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if oldSandbox.value != "access-key-b" {
		t.Fatalf("old sandbox after mutation = %q, want access-key-b", oldSandbox.value)
	}
	newSandbox := &fakeSandbox{}
	newSandbox.initialResolve(registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"))
	if newSandbox.value != "access-key-b" {
		t.Fatalf("new sandbox initial value = %q, want access-key-b", newSandbox.value)
	}
	if len(writer.values) != 0 {
		t.Fatalf("writer received %d token values", len(writer.values))
	}
}

func TestControllerSharesMemoryTokenAndPublishesEachProvider(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one"), testProvider("p2", "two")},
		profile:   testProfile(),
	}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a", "key-b", "key-b"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, logger, observe.New(logger))
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 0 || len(gatewayFake.updates) != 2 {
		t.Fatalf("first reconcile writes/updates = %d/%d, want 0/2", len(writer.values), len(gatewayFake.updates))
	}
	if len(gatewayFake.expiries) != 2 || !gatewayFake.expiries[0].Equal(gatewayFake.expiries[1]) {
		t.Fatalf("shared output expiries = %v, want identical", gatewayFake.expiries)
	}
	for _, providerID := range gatewayFake.updates {
		if providerID != "p1" && providerID != "p2" {
			t.Fatalf("Gateway updated unexpected provider %q", providerID)
		}
	}
	if len(writer.values) != 0 {
		t.Fatalf("writer received token values: %d", len(writer.values))
	}

	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 0 || len(gatewayFake.updates) != 4 {
		t.Fatalf("rotation writes/updates = %d/%d, want 0/4", len(writer.values), len(gatewayFake.updates))
	}
	if !gatewayFake.expiries[2].Equal(gatewayFake.expiries[3]) {
		t.Fatalf("rotated shared output expiries = %v, want identical", gatewayFake.expiries[2:])
	}
	if len(writer.events) != 0 {
		t.Fatalf("unexpected writer events: %v", writer.events)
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

func TestControllerRetriesGenerationAfterGatewayFailure(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile(), failPublishes: 1}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 0 || len(gatewayFake.updates) != 0 {
		t.Fatalf("after failed push writes/updates = %d/%d, want 0/0", len(writer.values), len(gatewayFake.updates))
	}
	firstNow := controller.now()
	controller.now = func() time.Time { return firstNow.Add(2 * time.Second) }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 0 || len(gatewayFake.updates) != 1 {
		t.Fatalf("after retry writes/updates = %d/%d, want 0/1", len(writer.values), len(gatewayFake.updates))
	}
	if reader.calls != 2 {
		t.Fatalf("reader calls = %d, want source fingerprint reread during pending retry", reader.calls)
	}
}

func TestControllerRetriesTransientNoDeliveryAndKeepsLastGoodState(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one")}, profile: testProfile(), noDelivery: 1}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	controller.stateMu.Lock()
	current := controller.instances[instanceKey{workspace: "team-a", providerID: "p1", credentialKey: "access_token"}]
	pending := current.pendingPublish
	published := current.publishedTokenDigest
	controller.stateMu.Unlock()
	if !pending || published != "" || len(writer.values) != 0 {
		t.Fatalf("after no receipt pending/writes = %v/%d, want true/0", pending, len(writer.values))
	}
	firstNow := controller.now()
	controller.now = func() time.Time { return firstNow.Add(2 * time.Second) }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if len(writer.values) != 0 || len(gatewayFake.updates) != 1 {
		t.Fatalf("after transient retry writes/updates = %d/%d, want 0/1", len(writer.values), len(gatewayFake.updates))
	}
	controller.stateMu.Lock()
	current = controller.instances[instanceKey{workspace: "team-a", providerID: "p1", credentialKey: "access_token"}]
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
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Millisecond, Gateway: gatewayFake}}, reader, writer, nil, nil)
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

func TestControllerWorkspaceReconcileIsolation(t *testing.T) {
	stalled := &fakeControllerGateway{listStarted: make(chan struct{}, 1), listRelease: make(chan struct{})}
	healthy := &fakeControllerGateway{}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{
		{Name: "team-a", PollInterval: time.Minute, Gateway: stalled},
		{Name: "team-b", PollInterval: time.Minute, Gateway: healthy},
	}, &fakeControllerReader{values: []string{"key-a"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	stalledDone := make(chan struct{})
	go func() {
		controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
		close(stalledDone)
	}()
	select {
	case <-stalled.listStarted:
	case <-time.After(time.Second):
		t.Fatal("stalled workspace did not enter ListProviders")
	}
	healthyDone := make(chan struct{})
	go func() {
		controller.reconcileWorkspace(context.Background(), controller.workspaces[1])
		close(healthyDone)
	}()
	select {
	case <-healthyDone:
	case <-time.After(time.Second):
		t.Fatal("healthy workspace was blocked by stalled workspace")
	}
	close(stalled.listRelease)
	select {
	case <-stalledDone:
	case <-time.After(time.Second):
		t.Fatal("stalled workspace did not finish after release")
	}
}

func TestControllerRemovesDeletedProviderOnSuccessfulRescan(t *testing.T) {
	gatewayFake := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("p1", "one"), testProvider("p2", "two")}, profile: testProfile()}
	reader := &fakeControllerReader{values: []string{"key-a"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController([]Registration{testRegistration("vault")}, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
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
	if len(controller.instances) != 1 || len(controller.sharedOutputs) != 1 {
		t.Fatalf("state after partial deletion = instances %d, shared outputs %d, want 1/1", len(controller.instances), len(controller.sharedOutputs))
	}
	controller.stateMu.Unlock()
	gatewayFake.mu.Lock()
	gatewayFake.providers = nil
	gatewayFake.mu.Unlock()
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	controller.stateMu.Lock()
	defer controller.stateMu.Unlock()
	if len(controller.instances) != 0 || len(controller.sharedOutputs) != 0 {
		t.Fatalf("state after full deletion = instances %d, shared outputs %d, want 0/0", len(controller.instances), len(controller.sharedOutputs))
	}
}

func TestControllerIsolatesProfilesAndProviderInstances(t *testing.T) {
	profileA := testManagedProfile("profile-a", "A_TOKEN", "hcv:secret/data/keys/a#private_key", "hcv:secret/data/tokens/a#access_token", "https://issuer-a.example.com/token", "client-a")
	profileB := testManagedProfile("profile-b", "B_TOKEN", "hcv:secret/data/keys/b#private_key", "hcv:secret/data/tokens/b#access_token", "https://issuer-b.example.com/token", "client-b")
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{
			testProviderType("a1", "a-one", "profile-a"), testProviderType("a2", "a-two", "profile-a"),
			testProviderType("b1", "b-one", "profile-b"), testProviderType("b2", "b-two", "profile-b"),
		},
		profiles: map[string]*openshell.ProviderProfile{"profile-a": profileA, "profile-b": profileB},
	}
	reader := &fakeControllerReader{values: []string{"key-a", "key-a", "key-b", "key-b"}}
	writer := &fakeControllerWriter{}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, reader, writer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])

	controller.stateMu.Lock()
	if len(controller.instances) != 4 {
		t.Fatalf("instances = %d, want 4", len(controller.instances))
	}
	for key, state := range controller.instances {
		if key.providerID == "a1" || key.providerID == "a2" {
			if state.registration.ProfileID != "profile-a" || state.registration.AccessTokenRef != "hcv:secret/data/tokens/a#access_token" {
				t.Fatalf("provider %s crossed profile-a registration: %+v", key.providerID, state.registration)
			}
		} else if state.registration.ProfileID != "profile-b" || state.registration.AccessTokenRef != "hcv:secret/data/tokens/b#access_token" {
			t.Fatalf("provider %s crossed profile-b registration: %+v", key.providerID, state.registration)
		}
	}
	controller.stateMu.Unlock()

	if len(writer.references) != 0 || len(writer.values) != 0 {
		t.Fatalf("writer calls = %d, values = %d, want no privatejwt token writes", len(writer.references), len(writer.values))
	}
	if len(gatewayFake.expiries) != 4 || !gatewayFake.expiries[0].Equal(gatewayFake.expiries[1]) || !gatewayFake.expiries[2].Equal(gatewayFake.expiries[3]) {
		t.Fatalf("profile shared output expiries = %v, want equal pairs", gatewayFake.expiries)
	}
	if got := registeredToken(t, controller, "a1", "a-one", "A_TOKEN", "hcv:secret/data/tokens/a#access_token"); got != "access-key-a" {
		t.Fatalf("profile-a token = %q, want access-key-a", got)
	}
	if got := registeredToken(t, controller, "b1", "b-one", "B_TOKEN", "hcv:secret/data/tokens/b#access_token"); got != "access-key-b" {
		t.Fatalf("profile-b token = %q, want access-key-b", got)
	}
	if len(gatewayFake.updates) != 4 {
		t.Fatalf("generation updates = %d, want 4", len(gatewayFake.updates))
	}
}

func TestControllerReadsAnnotationUpdatesAndDropsUnmanagedProfiles(t *testing.T) {
	profile := testProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one")},
		profiles:  map[string]*openshell.ProviderProfile{"profile": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-a" {
		t.Fatalf("token = %q", got)
	}
	profile.Annotations[credentialAnnotation("access_token", "client_id")] = "client-rotated"
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	controller.stateMu.Lock()
	state := controller.instances[instanceKey{workspace: "team-a", providerID: "p1", credentialKey: "access_token"}]
	if state == nil || state.contract.ClientID != "client-rotated" {
		controller.stateMu.Unlock()
		t.Fatalf("annotation update not applied: %+v", state)
	}
	controller.stateMu.Unlock()
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-b" {
		t.Fatalf("rotated contract token = %q, want reminted access-key-b", got)
	}
	delete(profile.Annotations, credentialAnnotation("access_token", "kind"))
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if _, matched, _ := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "p1", Provider: "one", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token"); matched {
		t.Fatal("unmanaged profile token remained")
	}
}

func TestControllerIsolatesSharedOutputAcrossProfiles(t *testing.T) {
	const sharedRef = "hcv:secret/data/tokens/shared#access_token"
	const sharedKey = "hcv:secret/data/keys/shared#private_key"
	profileA := testManagedProfile("profile-a", "A_TOKEN", sharedKey, sharedRef, "https://issuer-a.example.com/token", "client-a")
	profileA.Credentials[0].Refresh.Scopes = []string{"scope-a"}
	profileB := testManagedProfile("profile-b", "B_TOKEN", sharedKey, sharedRef, "https://issuer-b.example.com/token", "client-b")
	profileB.Credentials[0].Refresh.Scopes = []string{"scope-b"}
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProviderType("a1", "a-one", "profile-a"), testProviderType("b1", "b-one", "profile-b")},
		profiles:  map[string]*openshell.ProviderProfile{"profile-a": profileA, "profile-b": profileB},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-a"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) {
		return labeledMinter{label: contract.ClientID + "/" + contract.Scope}, nil
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "a1", "a-one", "A_TOKEN", sharedRef); got != "access-key-a-client-a/scope-a" {
		t.Fatalf("profile-a token = %q", got)
	}
	if got := registeredToken(t, controller, "b1", "b-one", "B_TOKEN", sharedRef); got != "access-key-a-client-b/scope-b" {
		t.Fatalf("profile-b token = %q", got)
	}
}

func TestControllerTwoExternalCredentialsIndependent(t *testing.T) {
	profile := testTwoCredentialProfile()
	profile.Annotations[credentialAnnotation("api_token", "source_poll_interval")] = "1ns"
	profile.Annotations[credentialAnnotation("billing_token", "source_poll_interval")] = "1ns"
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProviderType("p1", "one", "billing-oidc")},
		profiles:  map[string]*openshell.ProviderProfile{"billing-oidc": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) {
		return labeledMinter{label: contract.CredentialName + "/" + contract.ClientID}, nil
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens/api#access_token"); got != "access-key-a-api_token/api-client" {
		t.Fatalf("api token = %q", got)
	}
	if got := registeredToken(t, controller, "p1", "one", "API_TOKEN", "hcv:secret/data/tokens/api#access_token"); got != "access-key-a-api_token/api-client" {
		t.Fatalf("api alias = %q", got)
	}
	if got := registeredToken(t, controller, "p1", "one", "BILLING_TOKEN", "hcv:secret/data/tokens/billing#access_token"); got != "access-key-b-billing_token/billing-client" {
		t.Fatalf("billing token = %q", got)
	}
}

func TestControllerCredentialArrayReorderDoesNotSwapTokens(t *testing.T) {
	profile := testTwoCredentialProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProviderType("p1", "one", "billing-oidc")},
		profiles:  map[string]*openshell.ProviderProfile{"billing-oidc": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) {
		return labeledMinter{label: contract.CredentialName}, nil
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	api := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens/api#access_token")
	billing := registeredToken(t, controller, "p1", "one", "BILLING_TOKEN", "hcv:secret/data/tokens/billing#access_token")
	profile.Credentials[0], profile.Credentials[1] = profile.Credentials[1], profile.Credentials[0]
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens/api#access_token"); got != api {
		t.Fatalf("reordered api token = %q, want %q", got, api)
	}
	if got := registeredToken(t, controller, "p1", "one", "BILLING_TOKEN", "hcv:secret/data/tokens/billing#access_token"); got != billing {
		t.Fatalf("reordered billing token = %q, want %q", got, billing)
	}
}

func TestControllerSwappedEnvAndRefsKeepRegistryBindings(t *testing.T) {
	profile := testTwoCredentialProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProviderType("p1", "one", "billing-oidc")},
		profiles:  map[string]*openshell.ProviderProfile{"billing-oidc": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b", "key-c", "key-d"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) {
		return labeledMinter{label: contract.CredentialName}, nil
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	profile.Credentials[0].EnvVars, profile.Credentials[1].EnvVars = profile.Credentials[1].EnvVars, profile.Credentials[0].EnvVars
	profile.Annotations[credentialAnnotation("api_token", "access_token_ref")] = "hcv:secret/data/tokens/billing#access_token"
	profile.Annotations[credentialAnnotation("billing_token", "access_token_ref")] = "hcv:secret/data/tokens/api#access_token"
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "BILLING_TOKEN", "hcv:secret/data/tokens/billing#access_token"); !strings.Contains(got, "api_token") {
		t.Fatalf("billing env after swap = %q, want api_token grant", got)
	}
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens/api#access_token"); !strings.Contains(got, "billing_token") {
		t.Fatalf("access env after swap = %q, want billing_token grant", got)
	}
}

func TestControllerInsecureSkipVerifyChangeRemints(t *testing.T) {
	profile := testProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one")},
		profiles:  map[string]*openshell.ProviderProfile{"profile": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-a" {
		t.Fatalf("token = %q", got)
	}
	profile.Annotations[credentialAnnotation("access_token", "insecure_skip_verify")] = "true"
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-b" {
		t.Fatalf("flag change token = %q, want reminted access-key-b", got)
	}
}

func TestControllerCredentialRenameKeepsRegistryBinding(t *testing.T) {
	profile := testProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one")},
		profiles:  map[string]*openshell.ProviderProfile{"profile": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-a" {
		t.Fatalf("initial token = %q", got)
	}
	profile.Credentials[0].Name = "api_token"
	profile.Annotations = map[string]string{
		credentialAnnotation("api_token", "kind"):                 KindPrivateJWTRefresh,
		credentialAnnotation("api_token", "private_key_ref"):      "hcv:secret/data/keys#private_key",
		credentialAnnotation("api_token", "access_token_ref"):     "hcv:secret/data/tokens#access_token",
		credentialAnnotation("api_token", "client_id"):            "client",
		credentialAnnotation("api_token", "source_poll_interval"): "1ns",
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if _, ok := controller.instances[instanceKey{workspace: "team-a", providerID: "p1", credentialKey: "access_token"}]; ok {
		t.Fatal("old credential name instance remained")
	}
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got == "" {
		t.Fatal("renamed credential lost memory binding")
	}
}

func TestControllerLateMintDoesNotOverwriteNewContract(t *testing.T) {
	profile := testProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one")},
		profiles:  map[string]*openshell.ProviderProfile{"profile": profile},
	}
	started := make(chan struct{})
	release := make(chan struct{})
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) {
		return labeledMinter{label: contract.ClientID}, nil
	}
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-a-client" {
		t.Fatalf("initial token = %q", got)
	}
	controller.minterFactory = func(contract Contract) (Minter, error) {
		if contract.ClientID == "client" {
			return &blockingMinter{started: started, release: release, label: contract.ClientID}, nil
		}
		return labeledMinter{label: contract.ClientID}, nil
	}
	controller.stateMu.Lock()
	controller.sharedOutputs = map[outputKey]sharedOutput{}
	controller.stateMu.Unlock()
	controller.tokens.Clear()
	done := make(chan error, 1)
	go func() {
		_, _, err := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "p1", Provider: "one", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token")
		done <- err
	}()
	<-started
	profile.Annotations[credentialAnnotation("access_token", "client_id")] = "client-rotated"
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-b-client-rotated" {
		t.Fatalf("new contract token = %q", got)
	}
	close(release)
	if err := <-done; err != nil && !errors.Is(err, tokenregistry.ErrUnavailable) {
		t.Fatalf("stale lookup err = %v", err)
	}
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens#access_token"); got != "access-key-b-client-rotated" {
		t.Fatalf("stale mint overwrote token = %q", got)
	}
}

func TestControllerAccessTokenRefChangeDropsOldBinding(t *testing.T) {
	profile := testProfile()
	gatewayFake := &fakeControllerGateway{
		providers: []*datamodel.Provider{testProvider("p1", "one")},
		profiles:  map[string]*openshell.ProviderProfile{"profile": profile},
	}
	controller, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Minute, Gateway: gatewayFake}}, &fakeControllerReader{values: []string{"key-a", "key-b"}}, &fakeControllerWriter{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	controller.minterFactory = func(Contract) (Minter, error) { return fakeControllerMinter{}, nil }
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	profile.Annotations[credentialAnnotation("access_token", "access_token_ref")] = "hcv:secret/data/tokens/rotated#access_token"
	controller.reconcileWorkspace(context.Background(), controller.workspaces[0])
	if _, matched, _ := controller.tokens.Lookup(context.Background(), tokenregistry.Owner{Workspace: "team-a", ProviderID: "p1", Provider: "one", CredentialKey: "ACCESS_TOKEN"}, "hcv:secret/data/tokens#access_token"); matched {
		t.Fatal("old access_token_ref binding remained")
	}
	if got := registeredToken(t, controller, "p1", "one", "ACCESS_TOKEN", "hcv:secret/data/tokens/rotated#access_token"); got != "access-key-b" {
		t.Fatalf("new ref token = %q", got)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
