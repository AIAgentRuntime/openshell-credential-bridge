package gateway

import (
	"context"
	"fmt"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
)

const HCVGenerationConfig = "openshell.ai/credential-bridge.hcv_generation"

// ListWorkspaceProviders uses only the configured workspace's redacted metadata.
func (c *Client) ListWorkspaceProviders(ctx context.Context, workspace, page string) ([]*model.Provider, string, error) {
	if workspace == "" {
		return nil, "", ErrBinding
	}
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.ListProviders(rpcCtx, &pb.ListProvidersRequest{WorkspaceScope: namedWorkspaceScope(workspace), PageSize: listPageSize, PageToken: page})
	if err != nil {
		return nil, "", sanitizeRPCError(err, "cannot list workspace providers")
	}
	if response == nil {
		return nil, "", status.Error(codes.Unavailable, "Gateway returned no provider list")
	}
	return response.GetProviders(), response.GetNextPageToken(), nil
}

// PublishHCVHint sends exactly one idempotent metadata-only CAS intent. Retrying
// must reuse the original revision and generation, never refresh either here.
// Acceptance does not prove Supervisor application; zero targets is valid.
func (c *Client) PublishHCVHint(ctx context.Context, target Target, revision uint64, generation string) error {
	if err := validateTarget(target); err != nil {
		return err
	}
	if revision == 0 || !strings.HasPrefix(generation, "hcv:") || len(generation) != 40 {
		return ErrBinding
	}
	current, err := c.GetProvider(ctx, target.Workspace, target.ProviderName)
	if err != nil {
		return err
	}
	if err := validateProviderIdentity(target, current); err != nil {
		return err
	}
	if current.GetMetadata().GetResourceVersion() != revision {
		if current.GetConfig()[HCVGenerationConfig] == generation {
			return nil
		}
		return status.Error(codes.Aborted, "HCV metadata CAS changed")
	}
	req := &pb.UpdateProviderRequest{
		WorkspaceScope: namedWorkspaceScope(target.Workspace), RequestId: generation[4:],
		Provider: &model.Provider{Metadata: &model.ObjectMeta{Id: target.ProviderID, Name: target.ProviderName, Workspace: target.Workspace, ResourceVersion: revision}, Config: map[string]string{HCVGenerationConfig: generation}},
	}
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.UpdateProvider(rpcCtx, req)
	if err != nil {
		return sanitizeRPCError(err, "HCV metadata update failed")
	}
	provider := response.GetProvider()
	if err := validateProviderIdentity(target, provider); err != nil {
		return err
	}
	if provider.GetMetadata().GetResourceVersion() <= revision || provider.GetConfig()[HCVGenerationConfig] != generation {
		return fmt.Errorf("%w: HCV mutation acceptance not confirmed", ErrUncertain)
	}
	return nil
}

// GetProviderProfileAtScope selects the exact profile scope reported by Provider.
// Empty scope is platform; it is never inferred from a caller's namespace.
func (c *Client) GetProviderProfileAtScope(ctx context.Context, workspace, id string) (*pb.ProviderProfile, error) {
	if id == "" {
		return nil, ErrBinding
	}
	req := &pb.GetProviderProfileRequest{Id: id}
	if workspace != "" {
		req.WorkspaceScope = namedWorkspaceScope(workspace)
	}
	rpcCtx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.GetProviderProfile(rpcCtx, req)
	if err != nil {
		return nil, sanitizeRPCError(err, "cannot inspect scoped provider profile")
	}
	if response.GetProfile() == nil {
		return nil, status.Error(codes.Unavailable, "Gateway returned no profile")
	}
	return response.GetProfile(), nil
}

// NewHCVGeneration allocates an opaque marker with a valid durable UUID intent.
func NewHCVGeneration() (string, error) {
	id, err := newRequestID()
	if err != nil {
		return "", err
	}
	return "hcv:" + id, nil
}
