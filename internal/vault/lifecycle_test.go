package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
)

func runWorker(t *testing.T, c *Client) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Vault worker did not join after cancellation")
		}
	}
}

func awaitLifecycle(t *testing.T, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(2 * time.Second):
		t.Fatal("Vault lifecycle event did not occur")
	}
}

func healthyJSON(t *testing.T, w http.ResponseWriter, sealed bool) {
	t.Helper()
	writeJSON(t, w, 200, map[string]any{"initialized": true, "sealed": sealed, "standby": false})
}

func TestRunRecoversFromInitialOutageWithoutReadingSecrets(t *testing.T) {
	var recovering atomic.Bool
	var logins, reads atomic.Int32
	failed := make(chan struct{}, 16)
	healthy := make(chan struct{}, 16)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/login"):
			logins.Add(1)
			if !recovering.Load() {
				writeJSON(t, w, 503, map[string]any{"errors": []string{"temporary outage"}})
				notifyLifecycle(failed)
				return
			}
			authJSON(t, w, "recovered-token", 3600, false)
		case r.URL.Path == "/v1/sys/health":
			healthyJSON(t, w, false)
			notifyLifecycle(healthy)
		default:
			reads.Add(1)
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	cfg := testConfig(t, s.URL)
	cfg.Retry = config.Retry{InitialInterval: 20 * time.Millisecond, MaxInterval: 20 * time.Millisecond, Multiplier: 2}
	c := newClient(t, cfg)
	if logins.Load() != 0 {
		t.Fatal("constructor performed network authentication")
	}
	stop := runWorker(t, c)
	defer stop()
	awaitLifecycle(t, failed)
	if _, err := c.Read(t.Context(), "platform/secret", "team/path"); !errors.Is(err, backend.ErrTransient) {
		t.Fatalf("initial outage did not retain transient classification: %v", err)
	}
	recovering.Store(true)
	awaitLifecycle(t, healthy)
	if err := c.Check(t.Context()); err != nil {
		t.Fatalf("background authentication did not recover: %v", err)
	}
	if reads.Load() != 0 {
		t.Fatal("background recovery fetched secret data")
	}
	readOK(t, c)
}

func TestAuthenticationRetryJitterCapAndReset(t *testing.T) {
	var requests atomic.Int32
	var recovered atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if recovered.Load() {
			authJSON(t, w, "token", 60, false)
		} else {
			writeJSON(t, w, 503, map[string]any{"errors": []string{"outage"}})
		}
	}))
	defer s.Close()
	cfg := testConfig(t, s.URL)
	cfg.Retry = config.Retry{InitialInterval: 10 * time.Millisecond, MaxInterval: 25 * time.Millisecond, Multiplier: 2, Jitter: .2}
	c := newClient(t, cfg)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	c.random = func() float64 { return 1 }
	checkFailure := func(wantRequests int32) {
		t.Helper()
		if err := c.Check(t.Context()); !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("retry changed transient category: %v", err)
		}
		if requests.Load() != wantRequests {
			t.Fatalf("authentication requests = %d, want %d", requests.Load(), wantRequests)
		}
	}
	checkFailure(1)
	for i, delay := range []time.Duration{12 * time.Millisecond, 24 * time.Millisecond, 25 * time.Millisecond, 25 * time.Millisecond} {
		now = now.Add(delay - time.Nanosecond)
		checkFailure(int32(i + 1))
		now = now.Add(time.Nanosecond)
		checkFailure(int32(i + 2))
	}
	recovered.Store(true)
	now = now.Add(25 * time.Millisecond)
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	recovered.Store(false)
	c.random = func() float64 { return 0 }
	now = now.Add(time.Minute)
	checkFailure(7)
	now = now.Add(8*time.Millisecond - time.Nanosecond)
	checkFailure(7)
	now = now.Add(time.Nanosecond)
	checkFailure(8)
}

func TestWorkerAndConcurrentRequestsShareFailureCooldown(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		want   error
	}{
		{"transient", 503, backend.ErrTransient},
		{"denied", 403, backend.ErrUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			entered := make(chan struct{})
			release := make(chan struct{})
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if logins.Add(1) == 1 {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				writeJSON(t, w, tc.status, map[string]any{"errors": []string{"denied or unavailable"}})
			}))
			defer s.Close()
			cfg := testConfig(t, s.URL)
			cfg.Retry = config.Retry{InitialInterval: time.Second, MaxInterval: time.Minute, Multiplier: 2}
			c := newClient(t, cfg)
			var now atomic.Int64
			now.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
			c.now = func() time.Time { return time.Unix(0, now.Load()) }
			stop := runWorker(t, c)
			defer stop()
			awaitLifecycle(t, entered)
			var wg sync.WaitGroup
			results := make(chan error, 64)
			for range 64 {
				wg.Go(func() {
					_, err := c.Read(t.Context(), "secret", "path")
					results <- err
				})
			}
			close(release)
			wg.Wait()
			close(results)
			for err := range results {
				if !errors.Is(err, tc.want) || (tc.status == 403 && errors.Is(err, backend.ErrTransient)) {
					t.Fatalf("shared failure category changed: %v", err)
				}
			}
			if logins.Load() != 1 {
				t.Fatalf("failure storm performed %d logins", logins.Load())
			}
			now.Add(int64(time.Second))
			if err := c.Check(t.Context()); !errors.Is(err, tc.want) || logins.Load() != 2 {
				t.Fatalf("cooldown did not permit exactly one next attempt: %v", err)
			}
		})
	}
}

func TestRunRenewsIdleTokenAndPublishesReplacement(t *testing.T) {
	var logins, renewals, reads atomic.Int32
	healthy := make(chan struct{}, 16)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/login"):
			logins.Add(1)
			authJSON(t, w, "login-token", 60, true)
		case r.URL.Path == "/v1/auth/token/renew-self":
			if r.Header.Get("X-Vault-Token") != "login-token" {
				t.Error("worker renewed the wrong token")
			}
			renewals.Add(1)
			authJSON(t, w, "renewed-token", 120, true)
		case r.URL.Path == "/v1/sys/health":
			if r.Header.Get("X-Vault-Token") != "renewed-token" {
				t.Error("worker did not use its renewed token")
			}
			healthyJSON(t, w, false)
			notifyLifecycle(healthy)
		default:
			reads.Add(1)
			if r.Header.Get("X-Vault-Token") != "renewed-token" {
				t.Error("read did not use the worker's token")
			}
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	var now atomic.Int64
	now.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	c.now = func() time.Time { return time.Unix(0, now.Load()) }
	var logs bytes.Buffer
	observer := observe.New(slog.New(slog.NewJSONHandler(&logs, nil)))
	c.SetObserver(observer)
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	now.Add(int64(41 * time.Second))
	stop := runWorker(t, c)
	defer stop()
	awaitLifecycle(t, healthy)
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	stop()
	if logins.Load() != 1 || renewals.Load() != 1 || reads.Load() != 0 {
		t.Fatal("idle token was not renewed independently of secret reads")
	}
	readOK(t, c)
	metrics := httptest.NewRecorder()
	observer.ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(metrics.Body.String(), "openshell_hcv_operations_total{operation=\"renew\",result=\"success\"} 1\n") {
		t.Fatal("successful background renewal was not recorded")
	}
	for _, sensitive := range []string{"login-token", "renewed-token", "projected-jwt-one", "team/path"} {
		if strings.Contains(logs.String()+metrics.Body.String(), sensitive) {
			t.Fatal("renewal instrumentation exposed a credential or path")
		}
	}
}

func TestRunDetectsSealedVaultDespiteFreshToken(t *testing.T) {
	var sealed atomic.Bool
	var logins atomic.Int32
	healthy := make(chan struct{}, 16)
	unhealthy := make(chan struct{}, 16)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			logins.Add(1)
			authJSON(t, w, "token", 3600, false)
			return
		}
		if r.URL.Path != "/v1/sys/health" {
			t.Error("worker fetched a secret instead of checking health")
		}
		isSealed := sealed.Load()
		healthyJSON(t, w, isSealed)
		if isSealed {
			notifyLifecycle(unhealthy)
		} else {
			notifyLifecycle(healthy)
		}
	}))
	defer s.Close()
	cfg := testConfig(t, s.URL)
	cfg.Retry = config.Retry{InitialInterval: 10 * time.Millisecond, MaxInterval: 20 * time.Millisecond, Multiplier: 2}
	c := newClient(t, cfg)
	stop := runWorker(t, c)
	defer stop()
	awaitLifecycle(t, healthy)
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed.Store(true)
	awaitLifecycle(t, unhealthy)
	if err := c.Check(t.Context()); !errors.Is(err, backend.ErrUnavailable) || errors.Is(err, backend.ErrTransient) {
		t.Fatalf("sealed health did not fail closed: %v", err)
	}
	for len(healthy) != 0 {
		<-healthy
	}
	sealed.Store(false)
	awaitLifecycle(t, healthy)
	if err := c.Check(t.Context()); err != nil {
		t.Fatalf("unsealed Vault did not recover: %v", err)
	}
	if logins.Load() != 1 {
		t.Fatal("health recovery needlessly replaced a valid token")
	}
}

func TestRunCancellationDoesNotPoisonAuthentication(t *testing.T) {
	var logins atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if logins.Add(1) == 1 {
			close(entered)
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		authJSON(t, w, "token", 60, false)
	}))
	defer s.Close()
	defer close(release)
	c := newClient(t, testConfig(t, s.URL))
	stop := runWorker(t, c)
	defer stop()
	awaitLifecycle(t, entered)
	stop()
	if err := c.Check(t.Context()); err != nil || logins.Load() != 2 {
		t.Fatalf("canceled worker left a shared authentication failure: %v", err)
	}
}

func TestLifecycleMetricsCountActualRequestsAndRedactFailures(t *testing.T) {
	var requests atomic.Int32
	var recovered atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.HasSuffix(r.URL.Path, "/login") && recovered.Load() {
			authJSON(t, w, "sensitive-vault-token", 60, false)
			return
		}
		writeJSON(t, w, 403, map[string]any{"errors": []string{"sensitive-error-body"}})
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	var logs bytes.Buffer
	observer := observe.New(slog.New(slog.NewJSONHandler(&logs, nil)))
	c.SetObserver(observer)
	for range 10 {
		if err := c.Check(t.Context()); !errors.Is(err, backend.ErrUnauthenticated) || errors.Is(err, backend.ErrTransient) {
			t.Fatalf("denied login changed category during cooldown: %v", err)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("cooldown caused extra HTTP requests")
	}
	recovered.Store(true)
	now = now.Add(time.Minute)
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(t.Context(), "sensitive-mount", "sensitive-path"); !errors.Is(err, backend.ErrForbidden) {
		t.Fatalf("authorization denial changed category: %v", err)
	}
	metrics := httptest.NewRecorder()
	observer.ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	text := metrics.Body.String()
	for _, expected := range []string{
		"openshell_hcv_operations_total{operation=\"vault_request\",result=\"success\"} 2\n",
		fmt.Sprintf("openshell_hcv_operations_total{operation=\"vault_request\",result=\"error\"} %d\n", requests.Load()-2),
		"openshell_hcv_operations_total{operation=\"auth\",result=\"success\"} 2\n",
		"openshell_hcv_operations_total{operation=\"auth\",result=\"error\"} 1\n",
		"openshell_hcv_vault_retries_total 1\n",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("instrumentation omitted %q", expected)
		}
	}
	for _, sensitive := range []string{"sensitive-vault-token", "sensitive-error-body", "projected-jwt-one", "sensitive-mount", "sensitive-path", "tenant-role", c.cfg.Auth.JWTPath, c.cfg.Address} {
		if strings.Contains(logs.String()+text, sensitive) {
			t.Fatal("lifecycle instrumentation exposed sensitive data")
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatal("lifecycle log was not valid JSON")
		}
	}
}

func TestFailedReauthenticationCooldownCannotEnableStale(t *testing.T) {
	var logins atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			if logins.Add(1) == 1 {
				authJSON(t, w, "revoked-token", 60, false)
			} else {
				writeJSON(t, w, 503, map[string]any{"errors": []string{"outage"}})
			}
			return
		}
		writeJSON(t, w, 403, map[string]any{"errors": []string{"invalid token"}})
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	for range 10 {
		_, err := c.Read(t.Context(), "secret", "path")
		if err == nil || errors.Is(err, backend.ErrTransient) {
			t.Fatalf("known revoked token became stale-eligible during cooldown: %v", err)
		}
	}
	if logins.Load() != 2 {
		t.Fatal("failed reauthentication was not rate limited")
	}
}

func TestDeniedAuthenticationCannotBecomeTransientBeforeRecovery(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusForbidden)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := int(status.Load()); code == http.StatusOK {
			authJSON(t, w, "token", 60, false)
		} else {
			writeJSON(t, w, code, map[string]any{"errors": []string{"sensitive-error-body"}})
		}
	}))
	defer s.Close()
	c := newClient(t, testConfig(t, s.URL))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	if err := c.Check(t.Context()); !errors.Is(err, backend.ErrUnauthenticated) {
		t.Fatalf("login denial was not classified: %v", err)
	}
	for _, tc := range []struct {
		name   string
		status int32
		want   error
	}{
		{"outage after denial", http.StatusServiceUnavailable, backend.ErrUnauthenticated},
		{"intervening server error", http.StatusInternalServerError, backend.ErrUnavailable},
		{"outage after server error", http.StatusServiceUnavailable, backend.ErrUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status.Store(tc.status)
			now = now.Add(time.Minute)
			for range 10 {
				if err := c.Check(t.Context()); !errors.Is(err, tc.want) || errors.Is(err, backend.ErrTransient) {
					t.Fatalf("failed recovery erased prior authentication denial: %v", err)
				}
			}
		})
	}
	status.Store(http.StatusOK)
	now = now.Add(time.Minute)
	if err := c.Check(t.Context()); err != nil {
		t.Fatalf("successful authentication did not clear denial: %v", err)
	}
}

func notifyLifecycle(event chan<- struct{}) {
	select {
	case event <- struct{}{}:
	default:
	}
}

func TestRevocationRacingRenewalCannotRestoreRejectedToken(t *testing.T) {
	var logins, renewals atomic.Int32
	readEntered := make(chan struct{})
	releaseRead := make(chan struct{}, 1)
	var entered sync.Once
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/login"):
			token := "old-token"
			if logins.Add(1) > 1 {
				token = "new-token"
			}
			authJSON(t, w, token, 60, true)
		case r.URL.Path == "/v1/auth/token/renew-self":
			renewals.Add(1)
			authJSON(t, w, "old-token", 120, true)
		default:
			if r.Header.Get("X-Vault-Token") == "old-token" {
				entered.Do(func() { close(readEntered) })
				select {
				case <-releaseRead:
				case <-r.Context().Done():
					return
				}
				writeJSON(t, w, 403, map[string]any{"errors": []string{"invalid token"}})
				return
			}
			dataJSON(t, w)
		}
	}))
	defer s.Close()
	defer close(releaseRead)
	c := newClient(t, testConfig(t, s.URL))
	var now atomic.Int64
	now.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	c.now = func() time.Time { return time.Unix(0, now.Load()) }
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		data, err := c.Read(t.Context(), "secret", "path")
		if err == nil && data["api_key"] != "fixture-value" {
			err = backend.ErrInvalidData
		}
		result <- err
	}()
	awaitLifecycle(t, readEntered)
	now.Add(int64(41 * time.Second))
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	releaseRead <- struct{}{}
	if err := <-result; err != nil {
		t.Fatalf("renewal hid token revocation from the in-flight read: %v", err)
	}
	if logins.Load() != 2 || renewals.Load() != 1 {
		t.Fatal("rejected renewed token was not replaced exactly once")
	}
}
