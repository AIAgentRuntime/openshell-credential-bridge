// Package privatejwt implements Bridge-managed RFC 7523 client assertions.
package privatejwt

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	maxTokenResponse    = 64 * 1024
	maxTokenLifetime    = 30 * 24 * time.Hour
)

var (
	ErrTokenEndpoint = errors.New("token endpoint rejected private_key_jwt request")
	ErrKey           = errors.New("private_key_jwt key is invalid")
)

// TokenEndpointError classifies a token HTTP failure without retaining the
// upstream body or transport error in a loggable error chain.
type TokenEndpointError struct {
	Category   string
	StatusCode int
}

func (e *TokenEndpointError) Error() string {
	if e.StatusCode != 0 {
		return fmt.Sprintf("private_key_jwt token endpoint %s (HTTP status %d)", e.Category, e.StatusCode)
	}
	return "private_key_jwt token endpoint " + e.Category
}

func (e *TokenEndpointError) Unwrap() error {
	if e.Category == "status" {
		return ErrTokenEndpoint
	}
	return nil
}

// Config contains non-secret settings for one token exchange. Instance
// lifecycle, provider identity and key rotation state live in controller.go.
type Config struct {
	TokenEndpoint         string
	ClientID              string
	Audience              string
	AssertionAlgorithm    string
	CertificateThumbprint string
	Scope                 string
	AssertionTTL          time.Duration
	TokenTimeout          time.Duration
	InsecureSkipVerify    bool
}

// SecretReader returns current private-key material for an explicit source
// reference. Implementations must not persist or log the returned value.
type SecretReader interface {
	Read(context.Context, string) (string, error)
}

// Minter creates one access token from one freshly-read private key.
type Minter interface {
	Mint(context.Context, string) (Token, error)
}

// Token is held only in controller memory and is never serialized.
type Token struct {
	AccessToken string
	ExpiresAt   time.Time
}

// HTTPMinter exchanges RFC 7523 client assertions with an OAuth token endpoint.
type HTTPMinter struct {
	cfg   Config
	clock func() time.Time
	http  *http.Client
}

func NewHTTPMinter(cfg Config, client *http.Client) (*HTTPMinter, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	return &HTTPMinter{cfg: cfg, clock: time.Now, http: newTokenHTTPClient(client, cfg.InsecureSkipVerify)}, nil
}

func (m *HTTPMinter) Close() {
	if m == nil || m.http == nil {
		return
	}
	if transport, ok := m.http.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}

func newTokenHTTPClient(src *http.Client, insecure bool) *http.Client {
	out := &http.Client{}
	if src != nil {
		*out = *src
	}
	out.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("token endpoint redirects are disabled")
	}
	var transport *http.Transport
	if src != nil {
		if current, ok := src.Transport.(*http.Transport); ok && current != nil {
			transport = current.Clone()
		}
	}
	if transport == nil {
		if current, ok := http.DefaultTransport.(*http.Transport); ok && current != nil {
			transport = current.Clone()
		} else {
			transport = &http.Transport{}
		}
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if transport.TLSClientConfig != nil {
		tlsCfg = transport.TLSClientConfig.Clone()
	}
	tlsCfg.InsecureSkipVerify = insecure
	transport.TLSClientConfig = tlsCfg
	out.Transport = transport
	return out
}

// Mint parses the current key and creates fresh claims for every exchange.
func (m *HTTPMinter) Mint(ctx context.Context, privateKeyPEM string) (Token, error) {
	key, err := parseRSAKey(privateKeyPEM)
	if err != nil {
		return Token{}, err
	}
	now := m.clock().UTC()
	assertion, err := signAssertion(key, m.cfg, now)
	if err != nil {
		return Token{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", m.cfg.ClientID)
	form.Set("client_assertion_type", clientAssertionType)
	form.Set("client_assertion", assertion)
	if m.cfg.Scope != "" {
		form.Set("scope", m.cfg.Scope)
	}
	requestCtx := ctx
	if m.cfg.TokenTimeout > 0 {
		var cancel context.CancelFunc
		requestCtx, cancel = context.WithTimeout(ctx, m.cfg.TokenTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, m.cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Token{}, errors.New("cannot create token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	response, err := m.http.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return Token{}, &TokenEndpointError{Category: "canceled"}
		}
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutError(err) {
			return Token{}, &TokenEndpointError{Category: "timeout"}
		}
		if isTLSError(err) {
			return Token{}, &TokenEndpointError{Category: "tls"}
		}
		return Token{}, &TokenEndpointError{Category: "network"}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxTokenResponse+1))
	if err != nil || len(body) > maxTokenResponse {
		return Token{}, &TokenEndpointError{Category: "invalid_response"}
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return Token{}, &TokenEndpointError{Category: "status", StatusCode: response.StatusCode}
	}
	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &result); err != nil || strings.TrimSpace(result.AccessToken) == "" || result.ExpiresIn <= 0 {
		return Token{}, &TokenEndpointError{Category: "invalid_response"}
	}
	if result.ExpiresIn > int64(maxTokenLifetime/time.Second) {
		return Token{}, &TokenEndpointError{Category: "invalid_response"}
	}
	return Token{AccessToken: result.AccessToken, ExpiresAt: now.Add(time.Duration(result.ExpiresIn) * time.Second)}, nil
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isTLSError(err error) bool {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var recordHeader tls.RecordHeaderError
	return errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &recordHeader)
}

func validateConfig(cfg Config) error {
	u, err := url.Parse(cfg.TokenEndpoint)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.ContainsAny(cfg.TokenEndpoint, "\r\n\t ") {
		return errors.New("token endpoint must be an https URL without credentials, query, fragment or whitespace")
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return errors.New("token endpoint has an invalid port")
		}
	}
	if cfg.ClientID == "" || cfg.AssertionTTL < 30*time.Second || cfg.AssertionTTL > 10*time.Minute ||
		cfg.TokenTimeout < 100*time.Millisecond || cfg.TokenTimeout > 30*time.Second {
		return errors.New("private_key_jwt token configuration is incomplete or out of bounds")
	}
	return validateAssertionConfig(cfg.AssertionAlgorithm, cfg.CertificateThumbprint)
}

func validateAssertionConfig(algorithm, thumbprint string) error {
	switch algorithm {
	case "", "RS256":
		if thumbprint != "" {
			return errors.New("certificate_thumbprint requires assertion_algorithm PS256")
		}
	case "PS256":
		raw, err := base64.RawURLEncoding.Strict().DecodeString(thumbprint)
		if err != nil || len(raw) != sha256.Size || base64.RawURLEncoding.EncodeToString(raw) != thumbprint {
			return errors.New("certificate_thumbprint must be an unpadded base64url SHA-256 certificate thumbprint")
		}
	default:
		return errors.New("assertion_algorithm must be RS256 or PS256")
	}
	return nil
}

func parseRSAKey(value string) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode([]byte(value))
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, ErrKey
	}
	var key *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		key, _ = parsed.(*rsa.PrivateKey)
	}
	if key == nil {
		key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if key == nil || key.N.BitLen() < 2048 {
		return nil, ErrKey
	}
	if err := key.Validate(); err != nil {
		return nil, ErrKey
	}
	return key, nil
}

func signAssertion(key *rsa.PrivateKey, cfg Config, now time.Time) (string, error) {
	if err := validateAssertionConfig(cfg.AssertionAlgorithm, cfg.CertificateThumbprint); err != nil {
		return "", err
	}
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if cfg.AssertionAlgorithm == "PS256" {
		header["alg"] = "PS256"
		header["x5t#S256"] = cfg.CertificateThumbprint
	}
	audience := cfg.Audience
	if audience == "" {
		audience = cfg.TokenEndpoint
	}
	jti, err := randomJTI()
	if err != nil {
		return "", ErrKey
	}
	claims := map[string]any{
		"iss": cfg.ClientID,
		"sub": cfg.ClientID,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(cfg.AssertionTTL).Unix(),
		"jti": jti,
	}
	if cfg.AssertionAlgorithm == "PS256" {
		claims["nbf"] = now.Unix()
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", ErrKey
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", ErrKey
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedClaims := base64.RawURLEncoding.EncodeToString(claimsJSON)
	unsigned := encodedHeader + "." + encodedClaims
	digest := sha256.Sum256([]byte(unsigned))
	var signature []byte
	if cfg.AssertionAlgorithm == "PS256" {
		signature, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	} else {
		signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	}
	if err != nil {
		return "", ErrKey
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func randomJTI() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
