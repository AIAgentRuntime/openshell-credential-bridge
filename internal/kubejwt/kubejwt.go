// Package kubejwt mints short-lived Kubernetes service account tokens via the
// in-cluster TokenRequest API, using the credentials mounted into the calling
// pod. It never logs, caches, or persists tokens, and never follows redirects
// or uses an external proxy.
package kubejwt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHTTPSPort  = "443"
	expirationSeconds = 900
	requestTimeout    = 10 * time.Second

	maxResponseBytes   = 1 << 20 // 1 MiB
	maxCallerTokenSize = 1 << 16 // 64 KiB

	tokenPathFormat = "%s/api/v1/namespaces/%s/serviceaccounts/%s/token"
)

// Mount points inside the calling pod. Only in-package tests override these.
var (
	caCertFile      = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	callerTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

// Sentinel errors callers can match with errors.Is.
var (
	// ErrForbidden means the API server rejected the caller's identity (403).
	ErrForbidden = errors.New("kubejwt: access denied by the API server")
	// ErrInvalidIdentity means the namespace or service account name is malformed.
	ErrInvalidIdentity = errors.New("kubejwt: invalid namespace or service account name")
)

var (
	dnsLabelRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	hostRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

// Client issues TokenRequests against a fixed API server endpoint.
type Client struct {
	baseURL    string
	audience   string
	httpClient *http.Client
}

// New builds a Client from the in-cluster service environment. It requires
// KUBERNETES_SERVICE_HOST, optional KUBERNETES_SERVICE_PORT_HTTPS (default
// 443), and a readable CA bundle at the standard serviceaccount mount.
func New(audience string) (*Client, error) {
	if audience == "" {
		return nil, errors.New("kubejwt: audience is required")
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	if host == "" {
		return nil, errors.New("kubejwt: KUBERNETES_SERVICE_HOST is not set")
	}
	if net.ParseIP(host) == nil && (len(host) > 253 || !hostRE.MatchString(host)) {
		return nil, errors.New("kubejwt: KUBERNETES_SERVICE_HOST is not a valid host")
	}
	port := os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS")
	if port == "" {
		port = defaultHTTPSPort
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("kubejwt: invalid KUBERNETES_SERVICE_PORT_HTTPS %q", port)
	}

	caPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return nil, fmt.Errorf("kubejwt: cannot read CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("kubejwt: CA bundle contains no valid certificates")
	}

	transport := &http.Transport{
		// No external proxy and no redirects, ever.
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
	}
	return &Client{
		baseURL:  "https://" + net.JoinHostPort(host, port),
		audience: audience,
		httpClient: &http.Client{
			Timeout:       requestTimeout,
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

type tokenRequest struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Spec       tokenRequestSpec `json:"spec"`
}

type tokenRequestSpec struct {
	Audiences         []string `json:"audiences"`
	ExpirationSeconds int64    `json:"expirationSeconds"`
}

type tokenRequestResponse struct {
	Status struct {
		Token               string `json:"token"`
		ExpirationTimestamp string `json:"expirationTimestamp"`
	} `json:"status"`
}

// Token requests a single-audience token valid for 15 minutes for the given
// namespace and service account, authenticated with the pod's own mounted
// bearer token, which is re-read from disk on every call.
func (c *Client) Token(ctx context.Context, namespace, sa string) (string, error) {
	if !validDNSLabel(namespace) {
		return "", fmt.Errorf("%w: namespace %q", ErrInvalidIdentity, namespace)
	}
	if !validDNSSubdomain(sa) {
		return "", fmt.Errorf("%w: service account %q", ErrInvalidIdentity, sa)
	}
	callerToken, err := readCallerToken()
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(tokenRequest{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenRequest",
		Spec: tokenRequestSpec{
			Audiences:         []string{c.audience},
			ExpirationSeconds: expirationSeconds,
		},
	})
	if err != nil {
		return "", fmt.Errorf("kubejwt: cannot encode request: %w", err)
	}

	url := fmt.Sprintf(tokenPathFormat, c.baseURL, namespace, sa)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "", errors.New("kubejwt: cannot build request")
	}
	req.Header.Set("Authorization", "Bearer "+callerToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", errors.New("kubejwt: token request to the API server failed")
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden:
		return "", ErrForbidden
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return "", fmt.Errorf("kubejwt: token request failed with status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return "", errors.New("kubejwt: cannot read API server response")
	}
	if len(body) > maxResponseBytes {
		return "", errors.New("kubejwt: API server response too large")
	}

	var tr tokenRequestResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", errors.New("kubejwt: API server response is not valid JSON")
	}
	if !validTokenShape(tr.Status.Token) {
		return "", errors.New("kubejwt: API server returned an invalid token")
	}
	exp, err := time.Parse(time.RFC3339, tr.Status.ExpirationTimestamp)
	if err != nil {
		return "", errors.New("kubejwt: API server returned an invalid expiration timestamp")
	}
	if !exp.After(time.Now()) {
		return "", errors.New("kubejwt: API server returned an already expired token")
	}
	return tr.Status.Token, nil
}

// readCallerToken re-reads the mounted pod bearer token on every call; the
// kubelet rotates that file, so caching would serve stale credentials.
func readCallerToken() (string, error) {
	f, err := os.Open(callerTokenFile)
	if err != nil {
		return "", errors.New("kubejwt: cannot open caller token file")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCallerTokenSize+1))
	if err != nil {
		return "", fmt.Errorf("kubejwt: cannot read caller token: %w", err)
	}
	if len(data) > maxCallerTokenSize {
		return "", errors.New("kubejwt: caller token file too large")
	}
	token := strings.TrimSpace(string(data))
	if !validTokenShape(token) {
		return "", errors.New("kubejwt: caller token file contains an invalid token")
	}
	return token, nil
}

// validTokenShape accepts non-empty tokens without whitespace or control
// characters (JWTs are base64url with dots); it does not decode or verify them.
func validTokenShape(s string) bool {
	if s == "" {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f })
}

func validDNSLabel(s string) bool {
	return len(s) > 0 && len(s) <= 63 && dnsLabelRE.MatchString(s)
}

func validDNSSubdomain(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !validDNSLabel(label) {
			return false
		}
	}
	return true
}
