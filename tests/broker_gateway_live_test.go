//go:build integration

package tests

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	gateway "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// TestLiveBrokerGateway requires two preconfigured synthetic workspaces and a
// test-only mTLS operator. See docs/broker-acceptance.md for the fixture.
// It never changes workspace bindings, Vault policy or KV data.
func TestLiveBrokerGateway(t *testing.T) {
	address := os.Getenv("OCB_QA_GATEWAY")
	if address == "" {
		t.Skip("set OCB_QA_GATEWAY to the isolated test gateway host:port")
	}
	prefix, dir := os.Getenv("OCB_QA_PREFIX"), os.Getenv("OCB_QA_TLS")
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" || prefix == "" || !filepath.IsAbs(dir) {
		t.Fatal("require gateway host:port, workspace prefix and absolute TLS directory")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal("cannot load test operator key pair")
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatal("cannot load gateway CA")
	}
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12,
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := gateway.NewOpenShellClient(conn)
	const key = "QA_TOKEN"
	for _, source := range []string{"a", "b"} {
		for _, target := range []string{"a", "b"} {
			t.Run(source+"_to_"+target, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				scope := &model.WorkspaceSelector{Selection: &model.WorkspaceSelector_Workspace{Workspace: prefix + "-" + source}}
				var nonce [8]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("ocb-qa-%x", nonce)
				ref := fmt.Sprintf("hcv:secret/data/%s-%s/db#password", prefix, target)
				_, err := client.CreateProvider(ctx, &gateway.CreateProviderRequest{
					WorkspaceScope: scope, Provider: &model.Provider{
						Metadata: &model.ObjectMeta{Name: name}, Type: "broker-qa", Credentials: map[string]string{key: ref},
					},
				})
				if err == nil {
					t.Cleanup(func() {
						cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
						defer stop()
						if _, err := client.DeleteProvider(cleanup, &gateway.DeleteProviderRequest{WorkspaceScope: scope, Name: name}); err != nil {
							t.Errorf("delete temporary provider %s: %s", name, status.Code(err))
						}
					})
				}
				if source != target && status.Code(err) == codes.PermissionDenied {
					return
				}
				if err != nil {
					t.Fatalf("create provider: %s", status.Code(err))
				}
				out, err := client.GetProviderCredentials(ctx, &gateway.GetProviderCredentialsRequest{WorkspaceScope: scope, Name: name, CredentialKeys: []string{key}})
				if source != target {
					if status.Code(err) != codes.PermissionDenied {
						t.Fatal("cross-workspace document read was not denied")
					}
					return
				}
				if err != nil {
					t.Fatalf("resolve provider: %s", status.Code(err))
				}
				if len(out.GetCredentials()) != 1 || out.GetCredentials()[key].GetValue() != "qa-"+source+"-synthetic" {
					t.Fatal("incorrect synthetic field")
				}
			})
		}
	}
}
