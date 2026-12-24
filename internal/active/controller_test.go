package active

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/privatejwt"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeGateway struct {
	listErr     error
	lists       int
	profile     *pb.ProviderProfile
	partial     bool
	binding     *pb.ActiveCredentialBinding
	fail        bool
	writes      int
	generations []string
}

func (f *fakeGateway) ListActiveBindings(_ context.Context, _ string, _ string, page string) (*pb.ListActiveCredentialBindingsResponse, error) {
	f.lists++
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.binding == nil {
		return &pb.ListActiveCredentialBindingsResponse{}, nil
	}
	if f.partial {
		if page != "" {
			return nil, errors.New("snapshot expired")
		}
		return &pb.ListActiveCredentialBindingsResponse{Bindings: []*pb.ActiveCredentialBinding{f.binding}, NextPageToken: "next"}, nil
	}
	return &pb.ListActiveCredentialBindingsResponse{Bindings: []*pb.ActiveCredentialBinding{f.binding}}, nil
}
func (f *fakeGateway) GetProvider(context.Context, string, string) (*model.Provider, error) {
	return &model.Provider{Metadata: &model.ObjectMeta{Id: "id", Workspace: "ws", Name: "provider", ResourceVersion: f.binding.ProviderResourceVersion}, Type: "profile"}, nil
}
func (f *fakeGateway) GetProviderProfileAtScope(context.Context, string, string) (*pb.ProviderProfile, error) {
	if f.profile != nil {
		return f.profile, nil
	}
	return &pb.ProviderProfile{Id: "profile"}, nil
}
func (f *fakeGateway) PublishActiveGeneration(_ context.Context, _ *pb.ActiveCredentialBinding, g string) error {
	f.writes++
	f.generations = append(f.generations, g)
	if f.fail {
		return errors.New("uncertain")
	}
	return nil
}

type fakeDriver struct {
	value string
	reads int
	deny  bool
}

func (f *fakeDriver) ActiveReference(context.Context, storage.Owner, *model.CredentialHandle) (string, error) {
	return "hcv:secret/data/team/a#key", nil
}
func (f *fakeDriver) ReadActiveReference(context.Context, storage.Owner, *model.CredentialHandle, string) (string, error) {
	f.reads++
	if f.deny {
		return "", errors.New("denied")
	}
	return f.value, nil
}

func TestColdPublicationPendingBaselineChangeAndRestart(t *testing.T) {
	f := &fakeGateway{binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "A"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	c.Reconcile(t.Context())
	if f.writes != 1 || d.reads != 2 {
		t.Fatal("cold or unchanged reconciliation incorrect")
	}
	d.value = "B"
	f.fail = true
	c.Reconcile(t.Context())
	pending := f.generations[len(f.generations)-1]
	d.value = "C"
	f.fail = false
	c.Reconcile(t.Context())
	if f.generations[len(f.generations)-1] == pending {
		t.Fatal("obsolete pending generation replayed")
	}
	c.Reconcile(t.Context())
	if f.writes != 3 {
		t.Fatal("confirmation incorrectly marked newer cache value as published")
	}
	c.Reconcile(t.Context())
	if f.writes != 3 {
		t.Fatal("unchanged value loop")
	}
	d.deny = true
	c.Reconcile(t.Context())
	if f.writes != 3 {
		t.Fatal("deny published")
	}
	d.deny = false
	f.binding.Handle.Handle = "rebound"
	c.Reconcile(t.Context())
	if f.writes != 4 {
		t.Fatal("rebind not reconciled")
	}
	c.published = nil
	c.Reconcile(t.Context())
	if f.writes != 5 {
		t.Fatal("restart did not cold reconcile")
	}
	f.binding = nil
	c.Reconcile(t.Context())
	if f.writes != 5 || len(c.published) != 0 || len(c.pending) != 0 {
		t.Fatal("deleted binding published or retained publication bookkeeping")
	}
}

func TestColdDiscoveryExcludesPKJWTOutputWithoutRegistry(t *testing.T) {
	const prefix = "openshell.ai/credential-bridge/v1/credentials.key."
	profile := &pb.ProviderProfile{Id: "profile", Annotations: map[string]string{
		prefix + "kind": "private_jwt_refresh", prefix + "private_key_ref": "hcv:secret/data/team/sign#pem",
		prefix + "access_token_ref": "hcv:secret/data/team/a#key", prefix + "client_id": "fixture-client",
	}, Credentials: []*pb.ProviderProfileCredential{{Name: "key", EnvVars: []string{"KEY"}, Refresh: &pb.ProviderCredentialRefresh{Strategy: pb.ProviderCredentialRefreshStrategy_PROVIDER_CREDENTIAL_REFRESH_STRATEGY_EXTERNAL, TokenUrl: "https://issuer.example.com/token"}}}}
	contracts, rejected := privatejwt.ParseContracts(profile)
	if len(contracts) != 1 || len(rejected) != 0 {
		t.Fatalf("invalid test contract: %v", rejected)
	}
	f := &fakeGateway{profile: profile, binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "ALIAS", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "must-not-read"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("cold synthetic output entered ordinary Vault refresh")
	}
	profile.Annotations[prefix+"client_id"] = ""
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("malformed profile failed open")
	}
}

func TestIncompleteInventoryDoesNotWarmOrPublish(t *testing.T) {
	f := &fakeGateway{partial: true, binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
	d := &fakeDriver{value: "A"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	if d.reads != 0 || f.writes != 0 {
		t.Fatal("partial snapshot caused warming/publication")
	}
	f.partial = false
	c.Reconcile(t.Context())
	if d.reads != 1 || f.writes != 1 {
		t.Fatal("complete snapshot did not recover automatically")
	}
}

// Shared wrappers keep timer-triggered fixture I/O and test mutations ordered.
type scheduledGateway struct {
	*fakeGateway
	mu *sync.Mutex
}

func (g scheduledGateway) ListActiveBindings(ctx context.Context, w, d, p string) (*pb.ListActiveCredentialBindingsResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fakeGateway.ListActiveBindings(ctx, w, d, p)
}
func (g scheduledGateway) GetProvider(ctx context.Context, w, n string) (*model.Provider, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fakeGateway.GetProvider(ctx, w, n)
}
func (g scheduledGateway) GetProviderProfileAtScope(ctx context.Context, w, n string) (*pb.ProviderProfile, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fakeGateway.GetProviderProfileAtScope(ctx, w, n)
}
func (g scheduledGateway) PublishActiveGeneration(ctx context.Context, b *pb.ActiveCredentialBinding, s string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fakeGateway.PublishActiveGeneration(ctx, b, s)
}

type scheduledDriver struct {
	*fakeDriver
	mu *sync.Mutex
}

func (d scheduledDriver) ReadActiveReference(ctx context.Context, o storage.Owner, h *model.CredentialHandle, r string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.fakeDriver.ReadActiveReference(ctx, o, h, r)
}

func TestScheduledRefreshUnchangedChangeRetryAndDeny(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fakeGateway{binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}
		d := &fakeDriver{value: "A"}
		var mu sync.Mutex
		c := &Controller{Gateway: scheduledGateway{f, &mu}, Driver: scheduledDriver{d, &mu}, Workspaces: []string{"ws"}, Interval: 10 * time.Second, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		defer func() { cancel(); <-done }()
		step := func(delay time.Duration, assert func()) {
			time.Sleep(delay)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			assert()
		}
		synctest.Wait()
		step(30*time.Second, func() {
			if d.reads != 4 || f.writes != 1 {
				t.Fatal("unchanged scheduled value republished", d.reads, f.writes)
			}
			d.value = "B"
			f.fail = true
		})
		var pending string
		step(10*time.Second, func() { pending = f.generations[len(f.generations)-1]; d.deny = true })
		step(10*time.Second, func() {
			if f.writes != 2 {
				t.Fatal("failed fresh read published pending data")
			}
			d.deny = false
			f.fail = false
		})
		step(10*time.Second, func() {
			if f.writes != 3 || f.generations[len(f.generations)-1] != pending {
				t.Fatal("same generation retry did not recover")
			}
		})
		step(10*time.Second, func() {
			if f.writes != 3 {
				t.Fatal("accepted changed value republished")
			}
		})
	})
}

func TestUnimplementedInventoryStopsChecksWithExplicitDiagnostic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		g := &fakeGateway{listErr: status.Error(codes.Unimplemented, "upstream secret must not be logged")}
		d := &fakeDriver{value: "must-not-read"}
		c := &Controller{Gateway: g, Driver: d, Workspaces: []string{"ws", "other"}, Interval: time.Second, Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("unsupported API kept polling")
		}
		c.Reconcile(t.Context())
		if g.lists != 1 || d.reads != 0 || g.writes != 0 {
			t.Fatal("unsupported inventory retried or attempted alternate reads")
		}
		if strings.Count(logs.String(), "Gateway inventory API is unimplemented") != 1 || !strings.Contains(logs.String(), "broker.checkInterval=0s") || strings.Contains(logs.String(), "upstream secret") {
			t.Fatal("missing or unsafe capability diagnostic", logs.String())
		}
	})
}
