package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	openshell "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func TestDialRejectsInsecureTarget(t *testing.T) {
	t.Parallel()
	_, err := Dial(context.Background(), Config{
		Target:     "http://gateway.example.com:443",
		ServerName: "gateway.example.com",
		Timeout:    time.Second,
	})
	if err == nil || !errors.Is(err, ErrBinding) {
		t.Fatalf("error = %v, want ErrBinding", err)
	}
}

func TestLoadRootsRejectsNonCertificatePEM(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "ca.pem")
	writeTLSFileMode(t, path, []byte("-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n"), 0644)
	_, err := loadRoots(path)
	if err == nil || err.Error() != "gateway CA file contains no certificates" {
		t.Fatalf("error = %v", err)
	}
}

func TestLoadRootsAcceptsCertificateAndIgnoresExtraPEM(t *testing.T) {
	t.Parallel()
	caPEM, _ := issueCertificate(t, nil, nil, "test-ca", nil, nil, nil)
	path := filepath.Join(t.TempDir(), "ca.crt")
	writeTLSFileMode(t, path, append(append([]byte{}, caPEM...), []byte("-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n")...), 0644)
	if _, err := loadRoots(path); err != nil {
		t.Fatalf("loadRoots() = %v", err)
	}
}

func TestLoadClientCertificateAcceptsAnySubjectOU(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ou   []string
	}{
		{name: "operator", ou: []string{"operator"}},
		{name: "openshell-user", ou: []string{"openshell-user"}},
		{name: "custom", ou: []string{"platform"}},
		{name: "none", ou: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			certPEM, keyPEM := issueCertificate(t, nil, nil, "bridge", tt.ou, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
			certPath := filepath.Join(dir, "client.crt")
			keyPath := filepath.Join(dir, "client.key")
			writeTLSFile(t, certPath, certPEM)
			writeTLSFile(t, keyPath, keyPEM)
			if _, err := loadClientCertificate(certPath, keyPath); err != nil {
				t.Fatalf("loadClientCertificate() = %v", err)
			}
		})
	}
}

func TestLoadClientCertificateAcceptsMissingEKU(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPEM, keyPEM := issueCertificate(t, nil, nil, "bridge", nil, nil, nil)
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	writeTLSFileMode(t, certPath, certPEM, 0644)
	writeTLSFileMode(t, keyPath, keyPEM, 0644)
	if _, err := loadClientCertificate(certPath, keyPath); err != nil {
		t.Fatalf("loadClientCertificate() = %v", err)
	}
}

func TestLoadClientCertificateRejectsMismatchedKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPEM, _ := issueCertificate(t, nil, nil, "bridge", []string{"operator"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	_, otherKeyPEM := issueCertificate(t, nil, nil, "bridge", []string{"operator"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	writeTLSFile(t, certPath, certPEM)
	writeTLSFile(t, keyPath, otherKeyPEM)
	_, err := loadClientCertificate(certPath, keyPath)
	if err == nil || err.Error() != "invalid gateway client certificate or key" {
		t.Fatalf("error = %v", err)
	}
}

func TestDialAcceptsClientCertificatesRegardlessOfOU(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ou   []string
	}{
		{name: "operator", ou: []string{"operator"}},
		{name: "openshell-user", ou: []string{"openshell-user"}},
		{name: "custom", ou: []string{"platform"}},
		{name: "none", ou: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := newMTLSEnv(t, tt.ou)
			client := env.mustDial(t, env.clientCert, env.clientKey, env.caFile, env.serverName)
			defer client.Close()
			if _, _, err := client.ListProviders(context.Background(), ""); err != nil {
				t.Fatalf("ListProviders() = %v", err)
			}
			env.fake.mu.Lock()
			defer env.fake.mu.Unlock()
			if len(env.fake.authValues) != 0 {
				t.Fatalf("client mTLS sent Authorization metadata: %v", env.fake.authValues)
			}
		})
	}
}

func TestDialRejectsMismatchedClientKey(t *testing.T) {
	t.Parallel()
	env := newMTLSEnv(t, []string{"openshell-user"})
	_, otherKey := issueCertificate(t, env.caCert, env.caKey, "bridge", []string{"openshell-user"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	otherKeyPath := filepath.Join(t.TempDir(), "other.key")
	writeTLSFile(t, otherKeyPath, otherKey)
	if _, err := env.dial(t, env.clientCert, otherKeyPath, env.caFile, env.serverName); err == nil {
		t.Fatal("expected mismatched client key to fail")
	}
}

func TestDialRejectsWrongServerCA(t *testing.T) {
	t.Parallel()
	env := newMTLSEnv(t, []string{"openshell-user"})
	otherCA, otherKey := issueCertificate(t, nil, nil, "other-ca", nil, nil, nil)
	otherCAFile := filepath.Join(t.TempDir(), "other-ca.crt")
	writeTLSFile(t, otherCAFile, otherCA)
	_ = otherKey
	client, err := env.dial(t, env.clientCert, env.clientKey, otherCAFile, env.serverName)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, _, err := client.ListProviders(context.Background(), ""); err == nil {
		t.Fatal("expected wrong server CA to fail the RPC")
	}
}

func TestDialRejectsWrongServerName(t *testing.T) {
	t.Parallel()
	env := newMTLSEnv(t, []string{"openshell-user"})
	client, err := env.dial(t, env.clientCert, env.clientKey, env.caFile, "other-gateway")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, _, err := client.ListProviders(context.Background(), ""); err == nil {
		t.Fatal("expected SAN mismatch to fail the RPC")
	}
}

func TestDialDoesNotRequireGatewayListener(t *testing.T) {
	t.Parallel()
	env := newMTLSEnv(t, []string{"openshell-user"})
	client, err := Dial(context.Background(), Config{
		Target:         "https://127.0.0.1:1",
		CAFile:         env.caFile,
		ClientCertFile: env.clientCert,
		ClientKeyFile:  env.clientKey,
		ServerName:     env.serverName,
		Timeout:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Dial() = %v, want lazy client without a listener", err)
	}
	defer client.Close()
}

func TestDialAcceptsStandardSecretFilenamesWithoutEKU(t *testing.T) {
	t.Parallel()
	env := newMTLSEnvWithClientUsages(t, []string{"openshell-user"}, nil)
	dir := t.TempDir()
	certPEM, err := os.ReadFile(env.clientCert)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(env.clientKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(env.caFile)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	caPath := filepath.Join(dir, "ca.crt")
	writeTLSFileMode(t, certPath, certPEM, 0644)
	writeTLSFileMode(t, keyPath, keyPEM, 0644)
	writeTLSFileMode(t, caPath, caPEM, 0644)
	client := env.mustDial(t, certPath, keyPath, caPath, env.serverName)
	defer client.Close()
	if _, _, err := client.ListProviders(context.Background(), ""); err != nil {
		t.Fatalf("ListProviders() = %v", err)
	}
}

func TestDialRejectsUntrustedClientCertificate(t *testing.T) {
	t.Parallel()
	env := newMTLSEnv(t, []string{"openshell-user"})
	otherCA, otherKey := issueCertificate(t, nil, nil, "other-ca", nil, nil, nil)
	otherCACert, otherCAKey := parseCertificateAndKey(t, otherCA, otherKey)
	certPEM, keyPEM := issueCertificate(t, otherCACert, otherCAKey, "bridge", nil, nil, nil)
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	writeTLSFileMode(t, certPath, certPEM, 0644)
	writeTLSFileMode(t, keyPath, keyPEM, 0644)
	client, err := env.dial(t, certPath, keyPath, env.caFile, env.serverName)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, _, err := client.ListProviders(context.Background(), ""); err == nil {
		t.Fatal("expected untrusted client certificate to fail the RPC")
	}
}

type mtlsEnv struct {
	fake       *fakeOpenShell
	caFile     string
	clientCert string
	clientKey  string
	serverName string
	caCert     *x509.Certificate
	caKey      *rsa.PrivateKey
	addr       string
}

func newMTLSEnv(t *testing.T, clientOU []string) *mtlsEnv {
	return newMTLSEnvWithClientUsages(t, clientOU, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
}

func newMTLSEnvWithClientUsages(t *testing.T, clientOU []string, clientUsages []x509.ExtKeyUsage) *mtlsEnv {
	t.Helper()
	dir := t.TempDir()
	caPEM, caKeyPEM := issueCertificate(t, nil, nil, "test-ca", nil, nil, nil)
	caCert, caKey := parseCertificateAndKey(t, caPEM, caKeyPEM)
	serverPEM, serverKeyPEM := issueCertificate(t, caCert, caKey, "openshell-gateway", nil, []string{"openshell-gateway"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	clientPEM, clientKeyPEM := issueCertificate(t, caCert, caKey, "bridge", clientOU, nil, clientUsages)

	caFile := filepath.Join(dir, "ca.crt")
	serverCert := filepath.Join(dir, "server.crt")
	serverKey := filepath.Join(dir, "server.key")
	clientCert := filepath.Join(dir, "client.crt")
	clientKey := filepath.Join(dir, "client.key")
	writeTLSFile(t, caFile, caPEM)
	writeTLSFile(t, serverCert, serverPEM)
	writeTLSFile(t, serverKey, serverKeyPEM)
	writeTLSFile(t, clientCert, clientPEM)
	writeTLSFile(t, clientKey, clientKeyPEM)

	serverPair, err := tls.X509KeyPair(serverPEM, serverKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		t.Fatal("client CA pool")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fake := baseFake()
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverPair},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})))
	openshell.RegisterOpenShellServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		_ = listener.Close()
	})
	return &mtlsEnv{
		fake:       fake,
		caFile:     caFile,
		clientCert: clientCert,
		clientKey:  clientKey,
		serverName: "openshell-gateway",
		caCert:     caCert,
		caKey:      caKey,
		addr:       listener.Addr().String(),
	}
}

func (env *mtlsEnv) dial(t *testing.T, certFile, keyFile, caFile, serverName string) (*Client, error) {
	t.Helper()
	return Dial(context.Background(), Config{
		Target:         "https://" + env.addr,
		CAFile:         caFile,
		ClientCertFile: certFile,
		ClientKeyFile:  keyFile,
		ServerName:     serverName,
		Timeout:        2 * time.Second,
	})
}

func (env *mtlsEnv) mustDial(t *testing.T, certFile, keyFile, caFile, serverName string) *Client {
	t.Helper()
	client, err := env.dial(t, certFile, keyFile, caFile, serverName)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func writeTLSFile(t *testing.T, path string, data []byte) {
	writeTLSFileMode(t, path, data, 0600)
}

func writeTLSFileMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func issueCertificate(t *testing.T, parent *x509.Certificate, parentKey *rsa.PrivateKey, cn string, ou, dns []string, usages []x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, OrganizationalUnit: ou},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           usages,
		DNSNames:              dns,
		BasicConstraintsValid: true,
	}
	signer := parent
	signerKey := parentKey
	if signer == nil {
		template.IsCA = true
		template.KeyUsage |= x509.KeyUsageCertSign
		signer = template
		signerKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func parseCertificateAndKey(t *testing.T, certPEM, keyPEM []byte) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil {
		t.Fatal("decode test certificate")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestClientListProvidersFailsClosedOnUnauthenticated(t *testing.T) {
	fake := baseFake()
	fake.listError = status.Error(codes.Unauthenticated, "certificate is not authorized")
	client, cleanup := startFakeGateway(t, fake)
	defer cleanup()
	_, _, err := client.ListProviders(context.Background(), "")
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("error = %v, want unauthenticated", err)
	}
}
