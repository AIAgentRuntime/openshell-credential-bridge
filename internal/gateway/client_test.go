package gateway

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

const bufSize = 1 << 20

type fakeOpenShell struct {
	openshell.UnimplementedOpenShellServer

	mu                sync.Mutex
	provider          *datamodel.Provider
	refreshOwned      bool
	abortedOnce       bool
	unavailableOnce   bool
	blockList         bool
	listStarted       chan struct{}
	sameReferenceNoop bool
	noDeliveryOnce    bool
	deliveryReceipts  int
	updates           []*openshell.UpdateProviderRequest
	authValues        []string
}

func (f *fakeOpenShell) ListProviders(ctx context.Context, _ *openshell.ListProvidersRequest) (*openshell.ListProvidersResponse, error) {
	if f.blockList {
		if f.listStarted != nil {
			select {
			case f.listStarted <- struct{}{}:
			default:
			}
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &openshell.ListProvidersResponse{Providers: []*datamodel.Provider{proto.Clone(f.provider).(*datamodel.Provider)}}, nil
}

func (f *fakeOpenShell) GetProvider(ctx context.Context, _ *openshell.GetProviderRequest) (*openshell.ProviderResponse, error) {
	f.recordAuth(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	return &openshell.ProviderResponse{Provider: proto.Clone(f.provider).(*datamodel.Provider)}, nil
}

func (f *fakeOpenShell) GetProviderRefreshStatus(ctx context.Context, _ *openshell.GetProviderRefreshStatusRequest) (*openshell.GetProviderRefreshStatusResponse, error) {
	f.recordAuth(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.refreshOwned {
		return &openshell.GetProviderRefreshStatusResponse{}, nil
	}
	return &openshell.GetProviderRefreshStatusResponse{Credentials: []*openshell.ProviderCredentialRefreshStatus{{
		Provider:      f.provider.GetMetadata().GetName(),
		ProviderId:    f.provider.GetMetadata().GetId(),
		CredentialKey: "ACCESS_TOKEN",
	}}}, nil
}

func (f *fakeOpenShell) UpdateProvider(ctx context.Context, req *openshell.UpdateProviderRequest) (*openshell.ProviderResponse, error) {
	f.recordAuth(ctx)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, proto.Clone(req).(*openshell.UpdateProviderRequest))
	if f.abortedOnce {
		f.abortedOnce = false
		return nil, status.Error(codes.Aborted, "resource version conflict")
	}
	if f.unavailableOnce {
		f.unavailableOnce = false
		return nil, status.Error(codes.Unavailable, "temporary transport failure")
	}
	updated := proto.Clone(req.GetProvider()).(*datamodel.Provider)
	updated.Type = f.provider.Type
	f.provider = updated
	if !f.sameReferenceNoop {
		f.provider.Metadata.ResourceVersion++
	}
	response := &openshell.ProviderResponse{
		Provider:   &datamodel.Provider{Metadata: proto.Clone(f.provider.Metadata).(*datamodel.ObjectMeta), Type: f.provider.Type, Credentials: map[string]string{"ACCESS_TOKEN": "<redacted>"}},
		MutationId: "mutation-1",
	}
	if !f.sameReferenceNoop && !f.noDeliveryOnce {
		response.TargetReceipts = []*openshell.ProviderMutationReceipt{{ReceiptId: "receipt-1", MutationId: "mutation-1", Provider: f.provider.GetMetadata().GetName(), Workspace: f.provider.GetMetadata().GetWorkspace()}}
		f.deliveryReceipts++
	}
	f.noDeliveryOnce = false
	return response, nil
}

func (f *fakeOpenShell) recordAuth(ctx context.Context) {
	values := metadata.ValueFromIncomingContext(ctx, "authorization")
	f.mu.Lock()
	f.authValues = append(f.authValues, values...)
	f.mu.Unlock()
}

func startFakeGateway(t *testing.T, fake *fakeOpenShell) (*Client, func()) {
	return startFakeGatewayWithTimeout(t, fake, 5*time.Second)
}

func startFakeGatewayWithTimeout(t *testing.T, fake *fakeOpenShell, timeout time.Duration) (*Client, func()) {
	t.Helper()
	listener := bufconn.Listen(bufSize)
	server := grpc.NewServer()
	openshell.RegisterOpenShellServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	conn, err := grpc.DialContext(context.Background(), "bufnet", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
		return listener.Dial()
	}), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		server.Stop()
		listener.Close()
		t.Fatal(err)
	}
	client, err := NewClientFromConnWithTimeout(conn, "gateway-token", "isolated", timeout)
	if err != nil {
		conn.Close()
		server.Stop()
		listener.Close()
		t.Fatal(err)
	}
	return client, func() {
		_ = client.Close()
		server.Stop()
		_ = listener.Close()
	}
}

func fakeTarget() Target {
	return Target{Workspace: "isolated", ProviderID: "provider-id", ProviderName: "provider-name", ProviderType: "profile", CredentialKey: "ACCESS_TOKEN"}
}

func baseFake() *fakeOpenShell {
	return &fakeOpenShell{provider: &datamodel.Provider{
		Metadata:    &datamodel.ObjectMeta{Id: "provider-id", Name: "provider-name", Workspace: "isolated", ResourceVersion: 7},
		Type:        "profile",
		Credentials: map[string]string{"ACCESS_TOKEN": "<redacted>"},
	}}
}

func TestClientListProvidersUsesPerRPCTimeout(t *testing.T) {
	fake := baseFake()
	fake.blockList = true
	fake.listStarted = make(chan struct{}, 1)
	client, cleanup := startFakeGatewayWithTimeout(t, fake, 25*time.Millisecond)
	defer cleanup()
	started := make(chan error, 1)
	go func() {
		_, _, err := client.ListProviders(context.Background(), "")
		started <- err
	}()
	select {
	case <-fake.listStarted:
	case <-time.After(time.Second):
		t.Fatal("blocked ListProviders RPC did not start")
	}
	select {
	case err := <-started:
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("error = %v, want deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ListProviders ignored configured RPC timeout")
	}
}

func TestClientPublishUsesAuthBindingCASAndExpiry(t *testing.T) {
	fake := baseFake()
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()

	if _, err := client.Preflight(context.Background(), fakeTarget()); err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().Add(time.Hour)
	if err := client.PublishReference(context.Background(), fakeTarget(), "hcv:secret/data/service/token#access_token", expiresAt); err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(fake.updates))
	}
	req := fake.updates[0]
	if req.GetRequestId() == "" || req.GetProvider().GetMetadata().GetResourceVersion() != 7 {
		t.Fatalf("request identity/version = %q/%d", req.GetRequestId(), req.GetProvider().GetMetadata().GetResourceVersion())
	}
	if req.GetProvider().GetCredentials()["ACCESS_TOKEN"] != "hcv:secret/data/service/token#access_token" {
		t.Fatal("output reference was not sent on the bound credential key")
	}
	if req.GetCredentialExpirationTimes()["ACCESS_TOKEN"] == nil {
		t.Fatal("credential expiry was not sent")
	}
	for _, value := range fake.authValues {
		if value != "Bearer gateway-token" {
			t.Fatalf("authorization = %q", value)
		}
	}
}

func TestClientSameReferenceProducesMutationAndDeliveryReceipt(t *testing.T) {
	fake := baseFake()
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()
	if err := client.PublishReference(context.Background(), fakeTarget(), "hcv:secret/data/service/token#access_token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.deliveryReceipts != 1 {
		t.Fatalf("delivery receipts = %d, want 1", fake.deliveryReceipts)
	}
}

func TestClientSameReferenceUsesFreshControllerDeliveryGeneration(t *testing.T) {
	fake := baseFake()
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()
	reference := "hcv:secret/data/service/token#access_token"
	if err := client.PublishReference(context.Background(), fakeTarget(), reference, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := client.PublishReference(context.Background(), fakeTarget(), reference, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.updates) != 2 || fake.updates[0].GetProvider().GetCredentials()["ACCESS_TOKEN"] != reference || fake.updates[1].GetProvider().GetCredentials()["ACCESS_TOKEN"] != reference {
		t.Fatalf("same-reference credential updates were not preserved")
	}
	first := fake.updates[0].GetProvider().GetConfig()[DeliveryGenerationConfig]
	second := fake.updates[1].GetProvider().GetConfig()[DeliveryGenerationConfig]
	if first == "" || first == second || !isOwnedDeliveryGeneration(first) || !isOwnedDeliveryGeneration(second) {
		t.Fatalf("delivery generations = %q/%q, want distinct opaque values", first, second)
	}
	if fake.deliveryReceipts != 2 {
		t.Fatalf("delivery receipts = %d, want 2", fake.deliveryReceipts)
	}
}

func TestClientTransientNoDeliveryBecomesRetryable(t *testing.T) {
	fake := baseFake()
	fake.noDeliveryOnce = true
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()
	reference := "hcv:secret/data/service/token#access_token"
	if err := client.PublishReference(context.Background(), fakeTarget(), reference, time.Now().Add(time.Hour)); !errors.Is(err, ErrNoDelivery) {
		t.Fatalf("error = %v, want no-delivery error", err)
	}
	if err := client.PublishReference(context.Background(), fakeTarget(), reference, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsOccupiedControllerGenerationKey(t *testing.T) {
	fake := baseFake()
	fake.provider.Config = map[string]string{DeliveryGenerationConfig: "user-owned"}
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()
	if err := client.PublishReference(context.Background(), fakeTarget(), "hcv:secret/data/service/token#access_token", time.Now().Add(time.Hour)); !errors.Is(err, ErrBinding) {
		t.Fatalf("error = %v, want binding error", err)
	}
}

func TestClientPublishTransportReplayReusesRequestID(t *testing.T) {
	fake := baseFake()
	fake.unavailableOnce = true
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()

	if err := client.PublishReference(context.Background(), fakeTarget(), "hcv:secret/data/service/token#access_token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.updates) != 2 || fake.updates[0].GetRequestId() != fake.updates[1].GetRequestId() {
		t.Fatalf("request IDs = %q, %q", fake.updates[0].GetRequestId(), fake.updates[1].GetRequestId())
	}
}

func TestClientPublishCASConflictGetsFreshRequestID(t *testing.T) {
	fake := baseFake()
	fake.abortedOnce = true
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()

	if err := client.PublishReference(context.Background(), fakeTarget(), "hcv:secret/data/service/token#access_token", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.updates) != 2 || fake.updates[0].GetRequestId() == fake.updates[1].GetRequestId() {
		t.Fatalf("request IDs = %q, %q", fake.updates[0].GetRequestId(), fake.updates[1].GetRequestId())
	}
}

func TestClientRejectsSameReferenceNoop(t *testing.T) {
	fake := baseFake()
	fake.sameReferenceNoop = true
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()
	if err := client.PublishReference(context.Background(), fakeTarget(), "hcv:secret/data/service/token#access_token", time.Now().Add(time.Hour)); !errors.Is(err, ErrUncertain) {
		t.Fatalf("error = %v, want uncertain same-reference publication", err)
	}
}

func TestClientPreflightRejectsBindingAndRefreshOwnership(t *testing.T) {
	tests := []struct {
		name string
		edit func(*fakeOpenShell)
		want error
	}{
		{name: "refresh-owned", edit: func(fake *fakeOpenShell) { fake.refreshOwned = true }, want: ErrRefreshOwned},
		{name: "missing-cas", edit: func(fake *fakeOpenShell) { fake.provider.Metadata.ResourceVersion = 0 }, want: ErrBinding},
		{name: "wrong-provider", edit: func(fake *fakeOpenShell) { fake.provider.Metadata.Id = "other" }, want: ErrBinding},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := baseFake()
			tt.edit(fake)
			client, cleanup := startFakeGateway(t, fake)
			defer cleanup()
			_, err := client.Preflight(context.Background(), fakeTarget())
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}
