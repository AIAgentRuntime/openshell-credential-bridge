// Package vault implements a bounded KV v2 reader and dedicated field writer using the official Vault SDK.
package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/config"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/kubernetes"
)

// Client shares authentication, renewal and retry state between reads and Run.
// It never writes secret data; the optional worker only checks backend health.
// Option customizes a client beyond the configuration document. Service
// account JWTs delivered at runtime (tenant identities) travel this way,
// never through YAML.
type Option func(*Client)

// WithServiceAccountJWT authenticates as a fixed service-account token
// instead of reading the projected JWT file.
func WithServiceAccountJWT(jwt string) Option {
	return func(c *Client) { c.jwt = strings.TrimSpace(jwt) }
}

// WithJWTSource requests a fresh workload identity on each Kubernetes login.
// A failed request must never fall back to the local Gateway identity.
func WithJWTSource(source func(context.Context) (string, error)) Option {
	return func(c *Client) { c.jwtSource = source }
}

type Client struct {
	jwtSource     func(context.Context) (string, error)
	jwt           string // runtime-delivered SA JWT; empty = projected file
	cfg           config.Vault
	http          *http.Client
	observer      *observe.Observer // Set before the client is used.
	mu            sync.Mutex
	state         *tokenState
	flight        *authCall
	lastAuthErr   error
	denial        error // Cleared only by successful recovery.
	nextAttempt   time.Time
	retryInterval time.Duration
	available     bool
	now           func() time.Time
	random        func() float64
}

type tokenState struct {
	sdk               *api.Client // Immutable after publication, including its token.
	expires           time.Time
	renewAt           time.Time
	renewable         bool
	lookupUnavailable atomic.Bool
	invalidated       *atomic.Bool // Shared across renewals of the same token.
}

type authCall struct {
	done chan struct{}
	err  error
}

var _ backend.Reader = (*Client)(nil)

// New constructs a verified TLS transport. No environment credentials are used,
// and no authentication or secret request is made until Check, Run or Read.
func New(cfg config.Vault, opts ...Option) (*Client, error) {
	if cfg.Retry == (config.Retry{}) {
		cfg.Retry = config.Retry{InitialInterval: time.Second, MaxInterval: time.Minute, Multiplier: 2, Jitter: .2}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLS.CAFile != "" {
		pem, err := os.ReadFile(cfg.TLS.CAFile)
		if err != nil {
			return nil, fmt.Errorf("%w: CA file unreadable (%s)", backend.ErrTLS, diagnosticReason(err))
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("%w: system CA pool unavailable", backend.ErrTLS)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%w: CA bundle contains no usable certificates", backend.ErrTLS)
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: tlsConfig, TLSHandshakeTimeout: cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout, IdleConnTimeout: 90 * time.Second,
		MaxIdleConns: 100, MaxIdleConnsPerHost: 10, ForceAttemptHTTP2: true,
		// Proxy deliberately remains nil: deployment config, not process env,
		// controls the destination of JWTs, tokens and secret responses.
	}
	c := &Client{cfg: cfg, now: time.Now, random: rand.Float64}
	for _, opt := range opts {
		opt(c)
	}
	c.http = &http.Client{
		Transport: &observedTransport{base: transport, client: c}, Timeout: cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// Fail at startup for SDK construction errors, rather than first resolution.
	if _, err := c.newSDK(); err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	return c, nil
}

func (c *Client) newSDK() (*api.Client, error) {
	// Do not use api.DefaultConfig: it consumes VAULT_SKIP_VERIFY, agent/proxy
	// settings and other environment defaults. NewClient itself still inspects
	// the environment; overwrite every inherited header and credential before
	// any I/O. Malformed SDK environment settings fail closed, redacted.
	sdk, err := api.NewClient(&api.Config{
		Address: c.cfg.Address, HttpClient: c.http, Timeout: c.cfg.Timeout,
		MaxRetries: 0, DisableRedirects: true,
		MinRetryWait: time.Millisecond, MaxRetryWait: time.Millisecond,
	})
	if err != nil {
		return nil, backend.ErrUnavailable
	}
	sdk.SetToken("")
	sdk.SetHeaders(http.Header{api.RequestHeaderName: []string{"true"}})
	sdk.SetNamespace(c.cfg.Namespace)
	sdk.SetWrappingLookupFunc(func(string, string) string { return "" })
	return sdk, nil
}

// Read returns only the current KV v2 data map. Missing and deleted versions
// fail closed; SDK error bodies and request paths never cross this boundary.
func (c *Client) Read(ctx context.Context, mount, path string) (data map[string]any, err error) {
	if !safeReadPath(mount) || !safeReadPath(path) {
		return nil, backend.ErrInvalidData
	}
	callerCtx := ctx
	authorizationDenied := false
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	ctx = operationContext(ctx, "read")
	start := time.Now()
	defer cancel()
	defer func() {
		if callerErr := callerCtx.Err(); callerErr != nil {
			data, err = nil, callerErr
		} else if authorizationDenied && err != nil &&
			!errors.Is(err, backend.ErrNotFound) && !errors.Is(err, backend.ErrTLS) &&
			!errors.Is(err, backend.ErrInvalidData) {
			// Preserve the denial when authentication recovery cannot finish.
			data, err = nil, diagnosticCause(err, backend.ErrForbidden)
		} else if errors.Is(err, context.DeadlineExceeded) {
			// Distinguish a Vault-local timeout from an expired caller deadline.
			data, err = nil, diagnosticCause(err, backend.ErrTransient)
		}
		c.logOperation(ctx, "read", start, err)
	}()
	state, err := c.maintain(ctx, callerCtx, nil, false)
	if err != nil {
		return nil, err
	}
	secret, err := state.sdk.KVv2(mount).Get(ctx, path)
	authorizationDenied = invalidToken(err) || genericForbidden(err)
	reauthenticate := invalidToken(err)
	if genericForbidden(err) && !state.lookupUnavailable.Load() {
		// Vault can return the same generic 403 for ACL denial and a revoked
		// token. Check token validity without changing the original error's
		// security classification when lookup is unavailable.
		reauthenticate = lookupDenied(ctx, state)
	}
	if reauthenticate {
		state, err = c.maintain(ctx, callerCtx, state, false)
		if err != nil {
			return nil, err
		}
		secret, err = state.sdk.KVv2(mount).Get(ctx, path)
		if genericForbidden(err) && lookupDenied(ctx, state) {
			// A freshly issued token that cannot lookup itself lacks that
			// capability (or was immediately revoked). Fail closed and avoid
			// relogin on every subsequent ACL denial for this token lifetime.
			state.lookupUnavailable.Store(true)
		}
	}
	if invalidToken(err) {
		c.reject(state)
	}
	if err != nil {
		return nil, diagnosticFailure(ctx, err, "read", false)
	}
	if secret == nil || secret.Data == nil || (secret.VersionMetadata != nil &&
		(secret.VersionMetadata.Destroyed || !secret.VersionMetadata.DeletionTime.IsZero())) {
		return nil, diagnosticFailure(ctx, api.ErrSecretNotFound, "read", false)
	}
	return secret.Data, nil
}

// WriteField additively updates exactly one KV v2 field. Callers must enforce
// the write allowlist before reaching this boundary; this method never logs
// the locator, field, or value.
func (c *Client) WriteField(ctx context.Context, mount, path, key, value string) (err error) {
	if !safeReadPath(mount) || !safeReadPath(path) || !safeReadPath(key) || value == "" {
		return backend.ErrInvalidData
	}
	callerCtx := ctx
	authorizationDenied := false
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	ctx = operationContext(ctx, "write")
	start := time.Now()
	defer cancel()
	defer func() {
		if callerErr := callerCtx.Err(); callerErr != nil {
			err = callerErr
		} else if authorizationDenied && err != nil &&
			!errors.Is(err, backend.ErrTLS) && !errors.Is(err, backend.ErrInvalidData) {
			err = diagnosticCause(err, backend.ErrForbidden)
		} else if errors.Is(err, context.DeadlineExceeded) {
			err = diagnosticCause(err, backend.ErrTransient)
		}
		c.logOperation(ctx, "write", start, err)
	}()
	state, err := c.maintain(ctx, callerCtx, nil, false)
	if err != nil {
		return err
	}
	_, err = state.sdk.KVv2(mount).Patch(ctx, path, map[string]interface{}{key: value})
	authorizationDenied = invalidToken(err) || genericForbidden(err)
	if invalidToken(err) || genericForbidden(err) {
		state, err = c.maintain(ctx, callerCtx, state, false)
		if err != nil {
			return err
		}
		_, err = state.sdk.KVv2(mount).Patch(ctx, path, map[string]interface{}{key: value})
	}
	if invalidToken(err) {
		c.reject(state)
	}
	if err != nil {
		return diagnosticFailure(ctx, err, "write", false)
	}
	return nil
}

// authenticate is also used by callers that do not impose a separate total
// read timeout. Cancellation belongs to that caller, not shared retry state.
func (c *Client) authenticate(ctx context.Context, invalid *tokenState) (*tokenState, error) {
	return c.maintain(ctx, ctx, invalid, false)
}

func (c *Client) refresh(ctx context.Context, current *tokenState, forceLogin bool) (*tokenState, error) {
	if current != nil && !forceLogin && current.renewable && c.now().Before(current.expires) {
		start := time.Now()
		renewCtx := operationContext(ctx, "renew")
		secret, err := current.sdk.Auth().Token().RenewSelfWithContext(renewCtx, 0)
		if err == nil && !current.invalidated.Load() {
			state, stateErr := c.tokenState(secret, current.sdk.Token())
			if stateErr == nil && state.sdk.Token() == current.sdk.Token() {
				state.invalidated = current.invalidated
			}
			c.observer.Record("renew", operationResult(stateErr), time.Since(start))
			c.logOperation(ctx, "renew", start, stateErr)
			return state, stateErr
		}
		c.observer.Record("renew", operationResult(err), time.Since(start))
		c.logOperation(ctx, "renew", start, err)
		var response *api.ResponseError
		if err != nil && (!errors.As(err, &response) ||
			(response.StatusCode != 400 && response.StatusCode != 401 && response.StatusCode != 403)) {
			return nil, diagnosticFailure(renewCtx, err, "renew", true)
		}
		// Tokens with no renew-self capability, or at their maximum TTL,
		// are replaced through the same configured Kubernetes identity.
	}
	start := time.Now()
	state, err := c.login(ctx)
	c.observer.Record("auth", operationResult(err), time.Since(start))
	c.logOperation(ctx, "auth", start, err)
	return state, err
}

func (c *Client) login(ctx context.Context) (*tokenState, error) {
	ctx = operationContext(ctx, "auth")
	sdk, err := c.newSDK()
	if err != nil {
		return nil, err
	}
	// Recreate the auth method on every login: projected SA JWTs rotate and
	// the SDK's auth object snapshots the file contents during construction.
	// A configured token source is exclusive. Broker always sets one and clears
	// JWTPath; a failed TokenRequest must not fall back to a mounted file.
	jwt := c.jwt
	if c.jwtSource != nil {
		jwt, err = c.jwtSource(ctx)
		if err != nil || strings.TrimSpace(jwt) == "" {
			return nil, &diagnosticError{cause: backend.ErrUnauthenticated, operation: "auth", reason: "token_request_failed"}
		}
	} else if jwt == "" {
		rawJWT, err := os.ReadFile(c.cfg.Auth.JWTPath)
		if err != nil {
			return nil, &diagnosticError{cause: backend.ErrUnauthenticated, operation: "auth", reason: diagnosticReason(err)}
		}
		jwt = strings.TrimSpace(string(rawJWT))
	}
	if jwt == "" {
		return nil, &diagnosticError{cause: backend.ErrUnauthenticated, operation: "auth", reason: "jwt_empty"}
	}
	method, err := kubernetes.NewKubernetesAuth(c.cfg.Auth.Role,
		kubernetes.WithMountPath(c.cfg.Auth.Mount),
		kubernetes.WithServiceAccountToken(jwt))
	if err != nil {
		return nil, backend.ErrUnauthenticated
	}
	secret, err := sdk.Auth().Login(ctx, method)
	if err != nil {
		return nil, diagnosticFailure(ctx, err, "auth", true)
	}
	return c.tokenState(secret, "")
}

func (c *Client) tokenState(secret *api.Secret, previousToken string) (*tokenState, error) {
	if secret == nil || secret.Auth == nil || secret.Auth.LeaseDuration <= 0 ||
		int64(secret.Auth.LeaseDuration) > int64((1<<63-1)/time.Second) {
		return nil, backend.ErrUnauthenticated
	}
	token := secret.Auth.ClientToken
	if token == "" {
		token = previousToken
	}
	if token == "" {
		return nil, backend.ErrUnauthenticated
	}
	sdk, err := c.newSDK()
	if err != nil {
		return nil, err
	}
	sdk.SetToken(token)
	now := c.now()
	ttl := time.Duration(secret.Auth.LeaseDuration) * time.Second
	state := &tokenState{sdk: sdk, expires: now.Add(ttl), renewable: secret.Auth.Renewable, invalidated: &atomic.Bool{}}
	state.renewAt = state.expires
	if c.jwtSource != nil {
		// Recheck delegated RBAC periodically even when Vault allows perpetual renewals.
		state.renewable = false
		state.renewAt = now.Add(min(ttl-ttl/3, 10*time.Minute))
	} else if state.renewable {
		state.renewAt = now.Add(ttl - ttl/3)
	}
	return state, nil
}

func invalidToken(err error) bool {
	var response *api.ResponseError
	if !errors.As(err, &response) {
		return false
	}
	if response.StatusCode == http.StatusUnauthorized {
		return true
	}
	if response.StatusCode != http.StatusForbidden {
		return false
	}
	for _, message := range response.Errors {
		message = strings.ToLower(message)
		for _, marker := range []string{"invalid token", "token expired", "token is expired", "token has expired", "token revoked", "token is revoked"} {
			if strings.Contains(message, marker) {
				return true
			}
		}
	}
	return false
}

func genericForbidden(err error) bool {
	var response *api.ResponseError
	return errors.As(err, &response) && response.StatusCode == http.StatusForbidden && !invalidToken(err)
}

func lookupDenied(ctx context.Context, state *tokenState) bool {
	_, err := state.sdk.Auth().Token().LookupSelfWithContext(operationContext(ctx, "lookup"))
	var response *api.ResponseError
	return errors.As(err, &response) &&
		(response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden)
}

func classify(err error, auth bool) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(backend.ErrTransient, context.DeadlineExceeded)
	}
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	if errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &record) {
		return backend.ErrTLS
	}
	var response *api.ResponseError
	if errors.As(err, &response) {
		switch response.StatusCode {
		case 401:
			return backend.ErrUnauthenticated
		case 403:
			if auth || invalidToken(err) {
				return backend.ErrUnauthenticated
			}
			return backend.ErrForbidden
		case 404:
			if auth {
				return backend.ErrUnauthenticated
			}
			return backend.ErrNotFound
		case 502, 503, 504:
			for _, message := range response.Errors {
				if strings.Contains(strings.ToLower(message), "sealed") {
					// No policy flag enables stale serving for a sealed Vault.
					return backend.ErrUnavailable
				}
			}
			return backend.ErrTransient
		default:
			return backend.ErrUnavailable
		}
	}
	if errors.Is(err, api.ErrSecretNotFound) {
		return backend.ErrNotFound
	}
	var network net.Error
	if errors.As(err, &network) {
		return backend.ErrTransient
	}
	var syntax *json.SyntaxError
	var value *json.UnmarshalTypeError
	if errors.As(err, &syntax) || errors.As(err, &value) || !auth {
		return backend.ErrInvalidData
	}
	return backend.ErrUnauthenticated
}

func safeReadPath(s string) bool {
	if s == "" || strings.ContainsAny(s, "?#%\\") || strings.ContainsFunc(s, unicode.IsControl) {
		return false
	}
	for component := range strings.SplitSeq(s, "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return true
}
