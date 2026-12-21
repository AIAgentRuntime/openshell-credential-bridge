package active

import (
	"context"
	"crypto/sha256"
	"errors"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"google.golang.org/protobuf/proto"
	"io"
	"log/slog"
	"testing"
)

type uncertainGateway struct {
	beforePublish func()
	fakeGateway
	generation           string
	label                string
	lose                 bool
	accept               bool
	attempts             []*pb.ActiveCredentialBinding
	attemptedGenerations []string
	committedLabels      []string
	labels               map[string]string
}

func (f *uncertainGateway) GetProvider(context.Context, string, string) (*model.Provider, error) {
	return &model.Provider{Metadata: &model.ObjectMeta{Id: f.binding.ProviderId, Name: f.binding.Provider, Workspace: f.binding.Workspace, ResourceVersion: f.binding.ProviderResourceVersion}, Type: "profile", Config: map[string]string{"openshell.ai/credential-bridge.hcv_generation": f.generation}}, nil
}
func (f *uncertainGateway) PublishActiveGeneration(_ context.Context, b *pb.ActiveCredentialBinding, g string) error {
	if f.beforePublish != nil {
		hook := f.beforePublish
		f.beforePublish = nil
		hook()
	}
	f.attempts = append(f.attempts, proto.Clone(b).(*pb.ActiveCredentialBinding))
	f.attemptedGenerations = append(f.attemptedGenerations, g)
	if !proto.Equal(b, f.binding) {
		return errors.New("stale or rebound binding")
	}
	if _, ok := f.labels[g]; !ok {
		f.labels[g] = f.label
	}
	if !f.lose || f.accept {
		f.generation = g
		f.binding.ProviderResourceVersion++
		f.committedLabels = append(f.committedLabels, f.labels[g])
	}
	if f.lose {
		return errors.New("response lost")
	}
	return nil
}
func TestUncertainBThenSourceReturnsConfirmedA(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		name := "B-never-accepted"
		if accepted {
			name = "B-accepted-response-lost"
		}
		t.Run(name, func(t *testing.T) {
			f := &uncertainGateway{fakeGateway: fakeGateway{binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}, labels: map[string]string{}, label: "A"}
			d := &fakeDriver{value: "A"}
			c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			c.Reconcile(t.Context())
			key := bindingKey(f.binding)
			a := sha256.Sum256([]byte("A"))
			if c.published[key] != a || len(c.pending) != 0 {
				t.Fatal("A baseline not confirmed")
			}
			f.label = "B"
			d.value = "B"
			f.lose = true
			f.accept = accepted
			c.Reconcile(t.Context())
			pendingB := c.pending[key].generation
			if pendingB == "" || c.published[key] != a {
				t.Fatal("uncertainty lost published A baseline")
			}
			f.label = "A"
			d.value = "A"
			f.lose = false
			c.Reconcile(t.Context())
			if len(c.pending) != 0 || c.published[key] != a {
				t.Fatal("returned A left unresolved B pending or wrong baseline")
			}
			if len(f.attempts) != 3 || f.attemptedGenerations[2] == pendingB {
				t.Fatal("current A was not safely fenced without obsolete B replay")
			}
			if f.committedLabels[len(f.committedLabels)-1] != "A" {
				t.Fatal("last committed publication is not current A")
			}
			for _, b := range f.attempts {
				if b.Workspace != "ws" || b.ProviderId != "id" || b.Provider != "provider" || b.CredentialKey != "KEY" || b.Handle.Handle != "opaque" || b.Handle.Driver != "credential-bridge" {
					t.Fatal("owner/handle changed")
				}
			}
			want := uint64(2)
			if accepted {
				want = 3
			}
			if f.attempts[2].ProviderResourceVersion != want {
				t.Fatal("current A used stale revision")
			}
			c.Reconcile(t.Context())
			c.Reconcile(t.Context())
			if len(f.attempts) != 3 || len(c.pending) != 0 || c.published[key] != a {
				t.Fatal("stable retries published duplicate or retained pending")
			}
			commits := len(f.committedLabels)
			if f.PublishActiveGeneration(t.Context(), f.attempts[1], pendingB) == nil || len(f.committedLabels) != commits {
				t.Fatal("late obsolete B overwrote the current same-handle revision")
			}
			attempts := len(f.attempts)
			c.Reconcile(t.Context())
			if len(f.attempts) != attempts || len(c.pending) != 0 || c.published[key] != a {
				t.Fatal("late failed B disturbed stable A")
			}

		})
	}
}

func (f *uncertainGateway) ListActiveBindings(context.Context, string, string, string) (*pb.ListActiveCredentialBindingsResponse, error) {
	return &pb.ListActiveCredentialBindingsResponse{Bindings: []*pb.ActiveCredentialBinding{proto.Clone(f.binding).(*pb.ActiveCredentialBinding)}}, nil
}

func TestUncertainPublicationConcurrentRebindCannotBeOverwritten(t *testing.T) {
	f := &uncertainGateway{fakeGateway: fakeGateway{binding: &pb.ActiveCredentialBinding{Workspace: "ws", ProviderId: "id", Provider: "provider", CredentialKey: "KEY", ProviderResourceVersion: 1, Handle: &model.CredentialHandle{Driver: "credential-bridge", Handle: "opaque"}}}, labels: map[string]string{}, label: "A"}
	d := &fakeDriver{value: "A"}
	c := &Controller{Gateway: f, Driver: d, Workspaces: []string{"ws"}, AllowedPrefixes: []backend.Prefix{{Mount: "secret", Prefix: "team/"}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.Reconcile(t.Context())
	oldKey := bindingKey(f.binding)
	d.value = "B"
	f.label = "B"
	f.lose = true
	c.Reconcile(t.Context())
	obsolete := proto.Clone(f.attempts[1]).(*pb.ActiveCredentialBinding)
	oldGen := f.attemptedGenerations[1]
	d.value = "A"
	f.label = "A"
	f.lose = false
	f.beforePublish = func() { f.binding.Handle.Handle = "rebound"; f.binding.ProviderResourceVersion++ }
	c.Reconcile(t.Context())
	if f.binding.Handle.Handle != "rebound" || len(f.committedLabels) != 1 {
		t.Fatal("racing rebind overwritten")
	}
	c.Reconcile(t.Context())
	key := bindingKey(f.binding)
	if key == oldKey || len(c.pending) != 0 || c.published[key] != sha256.Sum256([]byte("A")) {
		t.Fatal("current rebind not reconciled")
	}
	if _, ok := c.published[oldKey]; ok {
		t.Fatal("stale baseline survived complete snapshot")
	}
	before := len(f.committedLabels)
	if f.PublishActiveGeneration(t.Context(), obsolete, oldGen) == nil || len(f.committedLabels) != before {
		t.Fatal("late obsolete B CAS overwrote current binding")
	}
	attempts := len(f.attempts)
	c.Reconcile(t.Context())
	if len(f.attempts) != attempts {
		t.Fatal("stable rebind caused duplicate loop")
	}
}
