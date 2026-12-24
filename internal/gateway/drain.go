package gateway

import (
	"context"
	"errors"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"sync"
	"time"
)

var ErrDraining = errors.New("Gateway publications are stopping")

// This conditional window covers one stock v0.1.11 poll interval. It is NOT
// installation evidence or a bound on remote delivery. No status RPC is made.
const recentDeliveryWindow = 10 * time.Second

type DrainResult struct {
	Reason   string
	InFlight int
}

// Fence exactly the mutation RPC, not preceding metadata reads. Already-issued
// RPCs retain their live context; after the fence, no retry/new update can start.
func (c *Client) updateProvider(ctx context.Context, req *pb.UpdateProviderRequest) (*pb.ProviderResponse, error) {
	c.publicationMu.Lock()
	if c.publicationStopping {
		c.publicationMu.Unlock()
		return nil, ErrDraining
	}
	if c.publicationActive == 0 {
		c.publicationIdle = make(chan struct{})
	}
	c.publicationActive++
	c.publicationMu.Unlock()
	response, err := c.api.UpdateProvider(ctx, req)
	c.publicationMu.Lock()
	// A transport/server failure can hide an accepted write. Retain a bounded
	// opportunity for normal delivery rather than treating uncertainty as idle.
	uncertain := err != nil && status.Code(err) != codes.PermissionDenied && status.Code(err) != codes.Unauthenticated && status.Code(err) != codes.InvalidArgument
	if uncertain || (err == nil && len(response.GetTargetReceipts()) > 0) {
		c.recentDeliveryAt = time.Now()
		c.recentDeliveryExpiry = time.Time{}
		for _, expiry := range req.GetCredentialExpirationTimes() {
			if expiry == nil || expiry.CheckValid() != nil {
				continue
			}
			at := expiry.AsTime()
			if c.recentDeliveryExpiry.IsZero() || at.Before(c.recentDeliveryExpiry) {
				c.recentDeliveryExpiry = at
			}
		}
	}
	c.publicationActive--
	if c.publicationActive == 0 {
		close(c.publicationIdle)
	}
	c.publicationMu.Unlock()
	return response, err
}

// DrainUpdates is for planned process termination only. It freezes new writes,
// lets issued writes finish, then retains ordinary UDS service only for the
// remainder of a recent-delivery window. It never asserts APPLIED, exports
// credentials, extends token expiry, polls readiness, or changes retry policy.
func (c *Client) DrainUpdates(ctx context.Context, stopBackground func()) DrainResult {
	var once sync.Once
	stop := func() {
		if stopBackground != nil {
			once.Do(stopBackground)
		}
	}
	defer stop()
	c.publicationMu.Lock()
	c.publicationStopping = true
	active, idle := c.publicationActive, c.publicationIdle
	c.publicationMu.Unlock()
	result := DrainResult{InFlight: active}
	if active > 0 {
		select {
		case <-idle:
		case <-ctx.Done():
			result.Reason = "in_flight_drain_cancelled"
			return result
		}
	}
	stop()
	if ctx.Err() != nil {
		result.Reason = "delivery_drain_cancelled"
		return result
	}
	c.publicationMu.Lock()
	at, expiry := c.recentDeliveryAt, c.recentDeliveryExpiry
	c.publicationMu.Unlock()
	if at.IsZero() || !time.Now().Before(at.Add(recentDeliveryWindow)) {
		result.Reason = "no_recent_delivery"
		return result
	}
	until := at.Add(recentDeliveryWindow)
	result.Reason = "recent_delivery_window_elapsed"
	if !expiry.IsZero() && !expiry.After(until) {
		until = expiry
		result.Reason = "delivery_expiry_reached"
	}
	if !time.Now().Before(until) {
		return result
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-timer.C:
		return result
	case <-ctx.Done():
		result.Reason = "delivery_drain_cancelled"
		return result
	}
}
