package vault

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

// SetObserver installs instrumentation before Check, Run or Read is called.
func (c *Client) SetObserver(observer *observe.Observer) {
	c.observer = observer
}

// Check authenticates once, with the configured timeout, without reading secrets.
// It shares any authentication already in progress and respects its cooldown.
func (c *Client) Check(ctx context.Context) error {
	_, err := c.authenticate(ctx, nil)
	return err
}

// Run authenticates, renews and probes Vault until ctx is canceled. Call it once,
// after the driver's listener is ready, and join it during shutdown. Run owns no
// detached goroutines; canceling ctx also cancels its in-flight Vault request.
// Healthy probes run every Retry.InitialInterval, or sooner when renewal is due.
// Failed attempts instead follow the shared, capped and jittered retry schedule.
func (c *Client) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		_, _ = c.maintain(ctx, ctx, nil, true)
		if ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		delay := c.cfg.Retry.InitialInterval
		now := c.now()
		if c.lastAuthErr != nil {
			delay = c.nextAttempt.Sub(now)
		} else if c.state != nil && c.state.renewAt.Sub(now) < delay {
			delay = c.state.renewAt.Sub(now)
		}
		c.mu.Unlock()
		timer.Reset(max(delay, time.Nanosecond))
	}
}

// maintain serializes authentication, renewal and worker health probes. The
// original caller context distinguishes caller cancellation from a local Vault
// timeout: only the latter is remembered as a transient backend failure.
func (c *Client) maintain(ctx, callerCtx context.Context, invalid *tokenState, probe bool) (*tokenState, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, classify(err, true)
		}
		c.mu.Lock()
		if invalid != nil {
			invalid.invalidated.Store(true)
		}
		if pending := c.flight; pending != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, classify(ctx.Err(), true)
			case <-pending.done:
				if pending.err != nil && !errors.Is(pending.err, context.Canceled) && !errors.Is(pending.err, context.DeadlineExceeded) {
					return nil, pending.err
				}
				continue
			}
		}
		now := c.now()
		if c.lastAuthErr != nil && now.Before(c.nextAttempt) {
			err := c.lastAuthErr
			delay := c.nextAttempt.Sub(now)
			c.mu.Unlock()
			c.observer.Log().DebugContext(ctx, "vault retry cooldown", "category", failureCategory(err), "retry_in", delay)
			return nil, err
		}
		state := c.state
		forceLogin := state != nil && state.invalidated.Load()
		needsAuth := state == nil || forceLogin || !now.Before(state.renewAt)
		// A previously failed health check must be retried even if the token
		// is still fresh; merely reusing it is not evidence of recovery.
		checkHealth := probe || (c.lastAuthErr != nil && !needsAuth)
		if !needsAuth && !checkHealth {
			c.mu.Unlock()
			return state, nil
		}
		call := &authCall{done: make(chan struct{})}
		c.flight = call
		c.mu.Unlock()

		opCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
		refreshed := state
		var err error
		if needsAuth {
			refreshed, err = c.refresh(opCtx, state, forceLogin)
		}
		if err == nil && checkHealth {
			err = c.health(opCtx, refreshed)
		}
		cancel()

		c.mu.Lock()
		if callerErr := callerCtx.Err(); callerErr != nil {
			// Waiters may elect another leader immediately. Never retain a
			// canceled caller's error as shared backend availability state.
			err = callerErr
		} else {
			if errors.Is(err, backend.ErrTransient) && c.denial != nil {
				// Only successful recovery may clear an observed denial,
				// including across intervening non-transient failures.
				err = diagnosticCause(err, c.denial)
			}
			if state != nil && state.invalidated.Load() {
				if err != nil && errors.Is(err, backend.ErrTransient) {
					// A known invalid token cannot authorize stale fallback just
					// because the subsequent login encounters an outage.
					err = diagnosticCause(err, backend.ErrUnauthenticated)
				} else if err == nil && !forceLogin && refreshed.sdk.Token() == state.sdk.Token() {
					// A concurrent read rejected this token during renewal or
					// probing. Do not republish the same rejected credential.
					refreshed.invalidated.Store(true)
					err = backend.ErrUnauthenticated
				}
			}
			if errors.Is(err, context.DeadlineExceeded) {
				err = diagnosticCause(err, backend.ErrTransient)
			}
			if refreshed != nil {
				c.state = refreshed
			}
			if err == nil {
				c.lastAuthErr = nil
				c.denial = nil
				c.nextAttempt = time.Time{}
				c.retryInterval = 0
				c.availabilityLocked(true)
			} else {
				c.failureLocked(err)
			}
		}
		call.err = err
		c.flight = nil
		close(call.done)
		c.mu.Unlock()
		return refreshed, err
	}
}

func (c *Client) health(ctx context.Context, state *tokenState) (err error) {
	start := time.Now()
	defer func() { c.logOperation(ctx, "health", start, err) }()
	ctx = operationContext(ctx, "health")
	health, err := state.sdk.Sys().HealthWithContext(ctx)
	if err != nil {
		failure := diagnosticFailure(ctx, err, "health", false)
		if errors.Is(failure, backend.ErrNotFound) {
			// A missing system endpoint says nothing about secret existence.
			return diagnosticCause(failure, backend.ErrUnavailable)
		}
		return failure
	}
	if health == nil || !health.Initialized || health.Sealed ||
		(health.RemovedFromCluster != nil && *health.RemovedFromCluster) ||
		(health.HAConnectionHealthy != nil && !*health.HAConnectionHealthy) {
		reason := "missing_health_response"
		if health != nil {
			switch {
			case !health.Initialized:
				reason = "uninitialized"
			case health.Sealed:
				reason = "sealed"
			case health.RemovedFromCluster != nil && *health.RemovedFromCluster:
				reason = "removed_from_cluster"
			default:
				reason = "ha_connection_unhealthy"
			}
		}
		status := 0
		if info, _ := ctx.Value(operationKey{}).(*operationInfo); info != nil {
			status = int(info.status.Load())
		}
		return &diagnosticError{cause: backend.ErrUnavailable, operation: "health", reason: reason, status: status}
	}
	return nil
}

// reject remembers explicit invalid-token responses after the one permitted
// read retry. Concurrent readers must not turn successful-but-invalid logins
// into an unbounded authentication storm.
func (c *Client) reject(state *tokenState) {
	state.invalidated.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != state {
		return
	}
	c.denial = backend.ErrUnauthenticated
	if c.flight == nil && c.lastAuthErr == nil {
		c.failureLocked(backend.ErrUnauthenticated)
	} else if c.lastAuthErr != nil {
		c.lastAuthErr = backend.ErrUnauthenticated
		c.availabilityLocked(false)
	}
}

func (c *Client) failureLocked(err error) {
	c.lastAuthErr = err
	if errors.Is(err, backend.ErrUnauthenticated) || errors.Is(err, backend.ErrForbidden) {
		c.denial = err
	}
	delay := c.retryDelayLocked()
	c.nextAttempt = c.now().Add(delay)
	c.availabilityLocked(false)
	c.observer.Retry()
	attrs := []slog.Attr{slog.String("category", failureCategory(err)), slog.Duration("retry_in", delay)}
	attrs = append(attrs, diagnosticAttrs(err)...)
	c.observer.Log().LogAttrs(context.Background(), slog.LevelWarn, "vault retry scheduled", attrs...)
}

func (c *Client) availabilityLocked(available bool) {
	c.observer.Auth(available)
	if c.available != available {
		c.available = available
		c.observer.Log().Info("vault availability changed", "available", available)
	}
}

// retryDelayLocked grows the unjittered interval, then clips the jittered
// result. The configured maximum therefore bounds the actual wait as well.
func (c *Client) retryDelayLocked() time.Duration {
	retry := c.cfg.Retry
	if c.retryInterval == 0 {
		c.retryInterval = retry.InitialInterval
	} else if next := float64(c.retryInterval) * retry.Multiplier; next >= float64(retry.MaxInterval) {
		c.retryInterval = retry.MaxInterval
	} else {
		c.retryInterval = time.Duration(next)
	}
	delay := float64(c.retryInterval)
	if retry.Jitter != 0 {
		delay *= 1 - retry.Jitter + 2*retry.Jitter*c.random()
	}
	if delay >= float64(retry.MaxInterval) {
		return retry.MaxInterval
	}
	return max(time.Duration(delay), time.Nanosecond)
}

func failureCategory(err error) string {
	switch {
	case errors.Is(err, backend.ErrTransient):
		return "transient"
	case errors.Is(err, backend.ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, backend.ErrForbidden):
		return "forbidden"
	case errors.Is(err, backend.ErrNotFound):
		return "not_found"
	case errors.Is(err, backend.ErrTLS):
		return "tls"
	case errors.Is(err, backend.ErrInvalidData):
		return "invalid_data"
	default:
		return "unavailable"
	}
}

func operationResult(err error) string {
	if err != nil {
		return "error"
	}
	return "success"
}

type observedTransport struct {
	base   *http.Transport
	client *Client
}

func (t *observedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	start := time.Now()
	if info, _ := request.Context().Value(operationKey{}).(*operationInfo); info != nil && info.name == "health" {
		// Vault's system health endpoint is global, not namespaced.
		request.Header.Del("X-Vault-Namespace")
	}
	response, err := t.base.RoundTrip(request)
	result := operationResult(err)
	info, _ := request.Context().Value(operationKey{}).(*operationInfo)
	if info != nil && response != nil {
		info.status.Store(int64(response.StatusCode))
	}
	if response != nil && response.StatusCode >= 300 {
		result = "error"
	}
	elapsed := time.Since(start)
	t.client.observer.Record("vault_request", result, elapsed)
	if logger := t.client.observer.Log(); logger.Enabled(request.Context(), slog.LevelDebug) {
		operation := ""
		if info != nil {
			operation = info.name
		}
		status := 0
		if response != nil {
			status = response.StatusCode
		}
		reason := diagnosticReason(err)
		if err == nil && result == "error" {
			reason = "http_status"
		}
		// Only allowlisted metadata: no URL, headers, bodies or raw errors.
		logger.LogAttrs(request.Context(), slog.LevelDebug, "vault HTTP request",
			slog.String("operation", operation), slog.Int("status", status),
			slog.String("result", result), slog.String("reason", reason),
			slog.Duration("duration", elapsed))
	}
	return response, err
}

func (t *observedTransport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
}
