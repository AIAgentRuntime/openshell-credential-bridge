package server

import (
	"context"
	"errors"

	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/credentials/v1"
	ext "github.com/AIAgentRuntime/openshell-credential-bridge/gen/extension/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Probe negotiates over the UDS without reading Vault or resolving a secret.
func Probe(ctx context.Context, path string) error {
	conn, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return errors.New("cannot connect to credential socket")
	}
	defer conn.Close()
	resp, err := pb.NewCredentialDriverClient(conn).GetCapabilities(ctx, &pb.GetCredentialDriverCapabilitiesRequest{Gateway: &ext.PeerMetadata{
		ProtocolVersion: &ext.ProtocolVersion{Major: 1}, ImplementationName: "credential-bridge/probe", ImplementationVersion: "1",
		SupportedCapabilities: []string{"openshell.credentials.contract"}, RequiredCapabilities: []string{"openshell.credentials.contract"},
	}})
	if err != nil {
		return errors.New("credential socket probe failed")
	}
	if resp.Extension == nil || resp.Extension.ProtocolVersion == nil || resp.Extension.ProtocolVersion.Major != 1 {
		return errors.New("credential socket protocol mismatch")
	}
	return nil
}
