package gateway

import (
	"context"
	model "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	pb "github.com/AIAgentRuntime/openshell-credential-bridge/gen/openshell/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c *Client) ListActiveBindings(ctx context.Context, workspace, driver, page string) (*pb.ListActiveCredentialBindingsResponse, error) {
	if workspace == "" || driver == "" {
		return nil, ErrBinding
	}
	ctx, cancel := c.rpcContext(ctx)
	defer cancel()
	result, err := c.api.ListActiveCredentialBindings(ctx, &pb.ListActiveCredentialBindingsRequest{
		WorkspaceScope: namedWorkspaceScope(workspace), Driver: driver, PageSize: listPageSize, PageToken: page,
	})
	if err != nil {
		return nil, sanitizeRPCError(err, "cannot list active bindings")
	}
	if result == nil {
		return nil, status.Error(codes.Unavailable, "missing active inventory")
	}
	return result, nil
}

// PublishActiveGeneration uses the discovered revision exactly; it never
// retries a conflict against a newer binding and never submits runtime values.
func (c *Client) PublishActiveGeneration(ctx context.Context, b *pb.ActiveCredentialBinding, generation string) error {
	if generation == "" {
		return ErrBinding
	}
	p, err := c.GetProvider(ctx, b.GetWorkspace(), b.GetProvider())
	if err != nil {
		return err
	}
	m := p.GetMetadata()
	if m.GetId() != b.GetProviderId() || m.GetName() != b.GetProvider() || m.GetWorkspace() != b.GetWorkspace() || m.GetResourceVersion() == 0 || m.GetResourceVersion() != b.GetProviderResourceVersion() {
		return ErrBinding
	}
	if p.GetConfig()["openshell.ai/credential-bridge.hcv_generation"] == generation {
		return nil
	}
	owned, err := c.RefreshOwned(ctx, b.GetWorkspace(), b.GetProvider(), b.GetCredentialKey())
	if err != nil {
		return err
	}
	if owned {
		return ErrRefreshOwned
	}
	id, err := newRequestID()
	if err != nil {
		return err
	}
	ctx, cancel := c.rpcContext(ctx)
	defer cancel()
	response, err := c.api.UpdateProvider(ctx, &pb.UpdateProviderRequest{WorkspaceScope: namedWorkspaceScope(b.GetWorkspace()), RequestId: id,
		Provider: &model.Provider{Metadata: &model.ObjectMeta{Name: b.GetProvider(), Workspace: b.GetWorkspace(), ResourceVersion: m.GetResourceVersion()},
			Type: p.GetType(), ProfileWorkspace: p.GetProfileWorkspace(), Config: map[string]string{"openshell.ai/credential-bridge.hcv_generation": generation}},
	})
	if err != nil {
		return sanitizeRPCError(err, "active binding CAS publication failed")
	}
	if response.GetMutationId() == "" || response.GetProvider().GetMetadata().GetResourceVersion() <= b.GetProviderResourceVersion() {
		return ErrUncertain
	}
	return nil
}

// GetProviderProfileAtScope selects the Provider's stored schema scope exactly.
// Empty means the established platform-profile scope, never a Vault identity.
func (c *Client) GetProviderProfileAtScope(ctx context.Context, workspace, id string) (*pb.ProviderProfile, error) {
	if id == "" {
		return nil, ErrBinding
	}
	req := &pb.GetProviderProfileRequest{Id: id}
	if workspace != "" {
		req.WorkspaceScope = namedWorkspaceScope(workspace)
	}
	ctx, cancel := c.rpcContext(ctx)
	defer cancel()
	result, err := c.api.GetProviderProfile(ctx, req)
	if err != nil {
		return nil, sanitizeRPCError(err, "cannot inspect exact provider profile scope")
	}
	if result.GetProfile() == nil {
		return nil, ErrBinding
	}
	return result.GetProfile(), nil
}
