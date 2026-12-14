// Package gateway calls the version-pinned OpenShell Provider API.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	maxTLSFileBytes = 1 << 20
	listPageSize    = 100
	// DeliveryGenerationConfig is controller-owned non-secret Provider config.
	// Its random value forces a fresh provider mutation without changing the
	// user-visible credential reference or depending on secret-derived hashes.
	DeliveryGenerationConfig = "openshell.ai/credential-bridge.delivery_generation"
	deliveryGenerationPrefix = "privatejwt:"
)

var (
	ErrBinding      = errors.New("gateway provider binding rejected")
	ErrUncertain    = errors.New("gateway provider update outcome is uncertain")
	ErrNoDelivery   = errors.New("gateway provider update has no delivery receipt")
	ErrRefreshOwned = errors.New("gateway credential is already refresh-owned")
)

// Config is the local Gateway operator-mTLS configuration. Bearer
// authentication is intentionally not supported: OpenShell rejects an
// Authorization header when an operator certificate is presented.
type Config struct {
	Target         string
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	ServerName     string
	Timeout        time.Duration
}

// Target identifies a Provider instance discovered from Gateway. It is never
// loaded from Bridge configuration; the controller obtains it from ListProviders.
type Target struct {
	Workspace     string
	ProviderID    string
	ProviderName  string
	ProviderType  string
	CredentialKey string
}

// Client is one local Gateway control-plane connection. Workspace identity is
// supplied per named workspace RPC; ListProviders always uses all_workspaces.
type Client struct {
	conn    *grpc.ClientConn
	api     openshell.OpenShellClient
	timeout time.Duration
}

// Dial opens a TLS-only Gateway connection with a dedicated OU=operator client
// certificate. The client certificate is loaded for every new TLS handshake so
// an atomic Secret replacement is picked up after the connection is rebuilt.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.Target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" ||
		u.Fragment != "" || strings.ContainsAny(cfg.Target, "\r\n\t ") {
		return nil, fmt.Errorf("%w: gateway target must be an https authority URL", ErrBinding)
	}
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("%w: gateway timeout must be positive", ErrBinding)
	}
	if cfg.ServerName == "" || strings.ContainsAny(cfg.ServerName, "\r\n\t /") {
		return nil, fmt.Errorf("%w: gateway server name is required", ErrBinding)
	}
	roots, err := loadRoots(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	certificate, err := loadOperatorCertificate(cfg.ClientCertFile, cfg.ClientKeyFile)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		ServerName:   cfg.ServerName,
		Certificates: []tls.Certificate{certificate},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := loadOperatorCertificate(cfg.ClientCertFile, cfg.ClientKeyFile)
			if err != nil {
				return nil, err
			}
			return &cert, nil
		},
	}
	dialCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	conn, err := grpc.DialContext(
		dialCtx,
		u.Host,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithBlock(),
	)
	if err != nil {
		return nil, errors.New("cannot connect to Gateway with operator mTLS")
	}
	return &Client{conn: conn, api: openshell.NewOpenShellClient(conn), timeout: cfg.Timeout}, nil
}

// NewClientFromConn adapts a generated client connection for deterministic
// tests. It has no authentication metadata and therefore exercises the same
// operator-mTLS RPC contract at the application boundary.
func NewClientFromConn(conn grpc.ClientConnInterface) (*Client, error) {
	return NewClientFromConnWithTimeout(conn, 5*time.Second)
}

// NewClientFromConnWithTimeout adapts a generated client connection for tests
// while preserving per-RPC deadline behavior and never injecting Bearer auth.
func NewClientFromConnWithTimeout(conn grpc.ClientConnInterface, timeout time.Duration) (*Client, error) {
	if conn == nil || timeout <= 0 {
		return nil, fmt.Errorf("%w: test client requires connection and timeout", ErrBinding)
	}
	return &Client{api: openshell.NewOpenShellClient(conn), timeout: timeout}, nil
}

func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *Client) rpcContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if c.timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.timeout)
}

// ListProviders returns one all-workspaces page of redacted Provider records.
func (c *Client) ListProviders(ctx context.Context, pageToken string) ([]*datamodel.Provider, string, error) {
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.ListProviders(rpcCtx, &openshell.ListProvidersRequest{
		WorkspaceScope: allWorkspacesScope(),
		PageSize:       listPageSize,
		PageToken:      pageToken,
	})
	if err != nil {
		return nil, "", sanitizeRPCError(err, "cannot list Gateway providers across workspaces")
	}
	if response == nil {
		return nil, "", status.Error(codes.Unavailable, "Gateway returned no provider list")
	}
	return response.GetProviders(), response.GetNextPageToken(), nil
}

func (c *Client) GetProvider(ctx context.Context, workspace, name string) (*datamodel.Provider, error) {
	if strings.TrimSpace(workspace) == "" || strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("%w: workspace and provider name are required", ErrBinding)
	}
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.GetProvider(rpcCtx, &openshell.GetProviderRequest{
		WorkspaceScope: namedWorkspaceScope(workspace),
		Name:           name,
	})
	if err != nil {
		return nil, sanitizeRPCError(err, "cannot inspect Gateway provider")
	}
	if response == nil || response.GetProvider() == nil {
		return nil, status.Error(codes.Unavailable, "Gateway returned no provider")
	}
	return response.GetProvider(), nil
}

func (c *Client) GetProviderProfile(ctx context.Context, workspace, id string) (*openshell.ProviderProfile, error) {
	if strings.TrimSpace(workspace) == "" || strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("%w: workspace and provider profile ID are required", ErrBinding)
	}
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.GetProviderProfile(rpcCtx, &openshell.GetProviderProfileRequest{
		WorkspaceScope: namedWorkspaceScope(workspace),
		Id:             id,
	})
	if err != nil {
		return nil, sanitizeRPCError(err, "cannot inspect Gateway provider profile")
	}
	if response == nil || response.GetProfile() == nil {
		return nil, status.Error(codes.Unavailable, "Gateway returned no provider profile")
	}
	return response.GetProfile(), nil
}

// RefreshOwned reports whether Gateway refresh state owns one credential.
func (c *Client) RefreshOwned(ctx context.Context, workspace, providerName, credentialKey string) (bool, error) {
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.GetProviderRefreshStatus(rpcCtx, &openshell.GetProviderRefreshStatusRequest{
		WorkspaceScope: namedWorkspaceScope(workspace),
		Provider:       providerName,
		CredentialKey:  credentialKey,
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return false, nil
		}
		return false, sanitizeRPCError(err, "cannot inspect Gateway refresh state")
	}
	return response != nil && len(response.GetCredentials()) != 0, nil
}

// Preflight re-reads and validates a discovered instance immediately before
// publication. The credential key may be absent when a static optional
// credential has not yet been published.
func (c *Client) Preflight(ctx context.Context, target Target) (*datamodel.Provider, error) {
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	provider, err := c.GetProvider(ctx, target.Workspace, target.ProviderName)
	if err != nil {
		return nil, err
	}
	if err := validateProviderIdentity(target, provider); err != nil {
		return nil, err
	}
	owned, err := c.RefreshOwned(ctx, target.Workspace, target.ProviderName, target.CredentialKey)
	if err != nil {
		return nil, err
	}
	if owned {
		return nil, ErrRefreshOwned
	}
	version := provider.GetMetadata().GetResourceVersion()
	if version == 0 {
		return nil, fmt.Errorf("%w: provider has no CAS resource version", ErrBinding)
	}
	return provider, nil
}

// PublishGeneration mutates only non-secret Provider config and expiry. The
// stable credential handle is pre-registered on the Provider; no credential
// value or hcv reference crosses this boundary during privatejwt rotation.
func (c *Client) PublishGeneration(ctx context.Context, target Target, expiresAt time.Time) error {
	if err := validateTarget(target); err != nil {
		return err
	}
	if expiresAt.IsZero() || !expiresAt.After(time.Now()) {
		return errors.New("gateway credential expiry is invalid")
	}
	for conflict := 0; conflict < 3; conflict++ {
		provider, err := c.Preflight(ctx, target)
		if err != nil {
			return err
		}
		requestID, err := newRequestID()
		if err != nil {
			return errors.New("cannot allocate Gateway request ID")
		}
		if existing := provider.GetConfig()[DeliveryGenerationConfig]; existing != "" && !isOwnedDeliveryGeneration(existing) {
			return fmt.Errorf("%w: controller-owned delivery generation key is occupied", ErrBinding)
		}
		req := updateRequest(target, provider.GetMetadata().GetResourceVersion(), expiresAt, requestID)
		rpcCtx, cancel := c.rpcContext(ctx)
		response, err := c.api.UpdateProvider(rpcCtx, req)
		cancel()
		if err == nil {
			return validateUpdateResponse(target, req.GetProvider().GetMetadata().GetResourceVersion(), response)
		}
		if status.Code(err) == codes.Aborted {
			continue
		}
		if status.Code(err) == codes.Unavailable || status.Code(err) == codes.DeadlineExceeded {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			replayCtx, replayCancel := c.rpcContext(ctx)
			replay, replayErr := c.api.UpdateProvider(replayCtx, req)
			replayCancel()
			if replayErr == nil {
				return validateUpdateResponse(target, req.GetProvider().GetMetadata().GetResourceVersion(), replay)
			}
			return fmt.Errorf("%w: Gateway update could not be reconciled", ErrUncertain)
		}
		return sanitizeRPCError(err, "Gateway provider update failed")
	}
	return fmt.Errorf("%w: Gateway provider CAS conflicted repeatedly", ErrUncertain)
}

// PublishReference is retained only for source compatibility with older
// callers; private_key_jwt never submits credential values during rotation.
func (c *Client) PublishReference(ctx context.Context, target Target, _ string, expiresAt time.Time) error {
	return c.PublishGeneration(ctx, target, expiresAt)
}

func updateRequest(target Target, version uint64, expiresAt time.Time, requestID string) *openshell.UpdateProviderRequest {
	return &openshell.UpdateProviderRequest{
		WorkspaceScope: namedWorkspaceScope(target.Workspace),
		Provider: &datamodel.Provider{
			Metadata: &datamodel.ObjectMeta{
				Id: target.ProviderID, Name: target.ProviderName, Workspace: target.Workspace, ResourceVersion: version,
			},
			Config: map[string]string{DeliveryGenerationConfig: deliveryGenerationPrefix + requestID},
		},
		CredentialExpirationTimes: map[string]*timestamppb.Timestamp{target.CredentialKey: timestamppb.New(expiresAt)},
		RequestId:                 requestID,
	}
}

func validateTarget(target Target) error {
	if target.Workspace == "" || target.ProviderID == "" || target.ProviderName == "" || target.ProviderType == "" || target.CredentialKey == "" {
		return fmt.Errorf("%w: incomplete provider target", ErrBinding)
	}
	return nil
}

func validateProviderIdentity(target Target, provider *datamodel.Provider) error {
	if provider == nil || provider.GetMetadata() == nil {
		return fmt.Errorf("%w: Gateway returned an incomplete provider", ErrBinding)
	}
	metadata := provider.GetMetadata()
	if metadata.GetId() != target.ProviderID || metadata.GetName() != target.ProviderName ||
		metadata.GetWorkspace() != target.Workspace || provider.GetType() != target.ProviderType {
		return fmt.Errorf("%w: Gateway provider identity or profile changed", ErrBinding)
	}
	return nil
}

func validateUpdateResponse(target Target, previousVersion uint64, response *openshell.ProviderResponse) error {
	if response == nil || response.GetMutationId() == "" {
		return fmt.Errorf("%w: Gateway returned no mutation receipt", ErrUncertain)
	}
	if len(response.GetTargetReceipts()) == 0 {
		return fmt.Errorf("%w: %w: Gateway returned no target delivery receipt", ErrNoDelivery, ErrUncertain)
	}
	provider := response.GetProvider()
	if err := validateProviderIdentity(target, provider); err != nil {
		return err
	}
	if provider.GetMetadata().GetResourceVersion() <= previousVersion {
		return fmt.Errorf("%w: Gateway did not advance provider resource version", ErrUncertain)
	}
	return nil
}

func isOwnedDeliveryGeneration(value string) bool {
	return strings.HasPrefix(value, deliveryGenerationPrefix) && len(strings.TrimPrefix(value, deliveryGenerationPrefix)) == 36
}

func namedWorkspaceScope(workspace string) *datamodel.WorkspaceSelector {
	return &datamodel.WorkspaceSelector{Selection: &datamodel.WorkspaceSelector_Workspace{Workspace: workspace}}
}

func allWorkspacesScope() *datamodel.WorkspaceSelector {
	return &datamodel.WorkspaceSelector{Selection: &datamodel.WorkspaceSelector_AllWorkspaces{AllWorkspaces: &datamodel.AllWorkspaces{}}}
}

func sanitizeRPCError(err error, message string) error {
	if err == nil {
		return nil
	}
	code := status.Code(err)
	if code == codes.OK || code == codes.Unknown {
		code = codes.Unavailable
	}
	return status.Error(code, message)
}

func loadOperatorCertificate(certPath, keyPath string) (tls.Certificate, error) {
	certPEM, err := readTLSFile(certPath, "client certificate")
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := readTLSFile(keyPath, "client key")
	if err != nil {
		return tls.Certificate{}, err
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, errors.New("invalid gateway client certificate or key")
	}
	if len(certificate.Certificate) == 0 {
		return tls.Certificate{}, errors.New("gateway client certificate is empty")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return tls.Certificate{}, errors.New("invalid gateway client certificate")
	}
	if len(leaf.Subject.OrganizationalUnit) != 1 || leaf.Subject.OrganizationalUnit[0] != "operator" {
		return tls.Certificate{}, errors.New("gateway client certificate must have exact OU=operator")
	}
	if !hasClientAuthUsage(leaf) {
		return tls.Certificate{}, errors.New("gateway client certificate must allow client authentication")
	}
	certificate.Leaf = leaf
	return certificate, nil
}

func hasClientAuthUsage(cert *x509.Certificate) bool {
	if len(cert.ExtKeyUsage) == 0 {
		return false
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func readTLSFile(path, description string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("gateway %s file is required", description)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open gateway %s file", description)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxTLSFileBytes || info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("invalid gateway %s file", description)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTLSFileBytes+1))
	if err != nil || len(data) == 0 || len(data) > maxTLSFileBytes {
		return nil, fmt.Errorf("invalid gateway %s file", description)
	}
	return data, nil
}

func loadRoots(path string) (*x509.CertPool, error) {
	data, err := readTLSFile(path, "CA")
	if err != nil {
		return nil, err
	}
	for rest := data; len(rest) > 0; {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return nil, errors.New("gateway CA file must not contain private keys")
		}
		rest = next
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("gateway CA file contains no certificates")
	}
	return roots, nil
}

func newRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
