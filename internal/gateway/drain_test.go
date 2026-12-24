package gateway

import (
	"context"
	"errors"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type drainAPI struct {
	pb.OpenShellClient
	call func(context.Context, *pb.UpdateProviderRequest) (*pb.ProviderResponse, error)
}

func (a *drainAPI) UpdateProvider(ctx context.Context, r *pb.UpdateProviderRequest, _ ...grpc.CallOption) (*pb.ProviderResponse, error) {
	return a.call(ctx, r)
}
func drainRequest(expiry time.Time) *pb.UpdateProviderRequest {
	r := &pb.UpdateProviderRequest{Provider: &model.Provider{Metadata: &model.ObjectMeta{ResourceVersion: 1}}}
	if !expiry.IsZero() {
		r.CredentialExpirationTimes = map[string]*timestamppb.Timestamp{"TOKEN": timestamppb.New(expiry)}
	}
	return r
}
func deliveryResponse() *pb.ProviderResponse {
	return &pb.ProviderResponse{TargetReceipts: []*pb.ProviderMutationReceipt{{ReceiptId: "receipt"}}}
}
func TestDrainWaitsForIssuedUpdateAndRecentDeliveryButFreezesNewWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		updated := make(chan struct{})
		var calls atomic.Int64
		c := &Client{api: &drainAPI{call: func(ctx context.Context, r *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
			calls.Add(1)
			close(entered)
			<-release
			return deliveryResponse(), nil
		}}}
		go func() {
			defer close(updated)
			if _, err := c.updateProvider(t.Context(), drainRequest(time.Now().Add(45*time.Second))); err != nil {
				t.Error(err)
			}
		}()
		<-entered
		stopped := make(chan struct{})
		done := make(chan DrainResult, 1)
		go func() { done <- c.DrainUpdates(t.Context(), func() { close(stopped) }) }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("RED: shutdown did not wait for issued mutation")
		default:
		}
		if _, err := c.updateProvider(t.Context(), drainRequest(time.Time{})); err != ErrDraining {
			t.Fatal("new write admitted during shutdown", err)
		}
		close(release)
		<-updated
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("background not stopped after in-flight completion")
		}
		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("recent accepted delivery lost its remaining window")
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if result := <-done; result.Reason != "recent_delivery_window_elapsed" {
			t.Fatal(result)
		}
		if calls.Load() != 1 {
			t.Fatal("new write reached Gateway")
		}
	})
}
func TestDrainNoRecentDeliveryExitsWithoutWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{}
		start := time.Now()
		result := c.DrainUpdates(t.Context(), nil)
		if !time.Now().Equal(start) || result.Reason != "no_recent_delivery" {
			t.Fatal("idle shutdown waited", result)
		}
	})
}

func TestDrainUsesOnlyRemainingRecentWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{api: &drainAPI{call: func(context.Context, *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
			return deliveryResponse(), nil
		}}}
		if _, err := c.updateProvider(t.Context(), drainRequest(time.Now().Add(45*time.Second))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(8 * time.Second)
		done := make(chan DrainResult, 1)
		go func() { done <- c.DrainUpdates(t.Context(), nil) }()
		synctest.Wait()
		time.Sleep(2*time.Second - time.Nanosecond)
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("recent window cut short")
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if r := <-done; r.Reason != "recent_delivery_window_elapsed" {
			t.Fatal(r)
		}
	})
}
func TestDrainExpiredWindowExitsImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{api: &drainAPI{call: func(context.Context, *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
			return deliveryResponse(), nil
		}}}
		_, err := c.updateProvider(t.Context(), drainRequest(time.Now().Add(45*time.Second)))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(18 * time.Second)
		start := time.Now()
		if r := c.DrainUpdates(t.Context(), nil); r.Reason != "no_recent_delivery" || !time.Now().Equal(start) {
			t.Fatal("already settled update delayed exit", r)
		}
	})
}
func TestDrainDoesNotWaitBeyondKnownTokenExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{api: &drainAPI{call: func(context.Context, *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
			return deliveryResponse(), nil
		}}}
		_, err := c.updateProvider(t.Context(), drainRequest(time.Now().Add(3*time.Second)))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan DrainResult, 1)
		go func() { done <- c.DrainUpdates(t.Context(), nil) }()
		synctest.Wait()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if r := <-done; r.Reason != "delivery_expiry_reached" {
			t.Fatal(r)
		}
	})
}
func TestDrainCancellationAndUnknownOutcomeRemainBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		updated := make(chan struct{})
		c := &Client{api: &drainAPI{call: func(context.Context, *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
			close(entered)
			<-release
			return nil, errors.New("lost response")
		}}}
		go func() {
			defer close(updated)
			_, _ = c.updateProvider(t.Context(), drainRequest(time.Now().Add(45*time.Second)))
		}()
		<-entered
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan DrainResult, 1)
		var stops atomic.Int64
		go func() { done <- c.DrainUpdates(ctx, func() { stops.Add(1) }) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		if r := <-done; r.Reason != "in_flight_drain_cancelled" {
			t.Fatal(r)
		}
		if stops.Load() != 1 {
			t.Fatal("background not cancelled exactly once")
		}
		close(release)
		<-updated
		// Unknown outcome is not silently classified as no recent delivery.
		ctx2, cancel2 := context.WithTimeout(t.Context(), time.Second)
		defer cancel2()
		done2 := make(chan DrainResult, 1)
		go func() { done2 <- c.DrainUpdates(ctx2, nil) }()
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		if r := <-done2; r.Reason != "delivery_drain_cancelled" {
			t.Fatal(r)
		}
	})
}
func TestDrainNoTargetsNeedsNoDeliveryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{api: &drainAPI{call: func(context.Context, *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
			return &pb.ProviderResponse{}, nil
		}}}
		_, err := c.updateProvider(t.Context(), drainRequest(time.Now().Add(time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if r := c.DrainUpdates(t.Context(), nil); r.Reason != "no_recent_delivery" || !time.Now().Equal(start) {
			t.Fatal("zero-target update delayed shutdown", r)
		}
	})
}
