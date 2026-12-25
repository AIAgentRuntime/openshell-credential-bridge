package driver

import (
	"context"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/backend"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/observe"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/tokenregistry"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"log/slog"
)

func resolveIdentityAttrs(owner storage.Owner, requestID string) []slog.Attr {
	return []slog.Attr{slog.String("resolve_origin", "gateway_rpc"), slog.String("workspace", observe.SafeLabel(owner.Workspace)), slog.String("provider_id", observe.SafeLabel(owner.ProviderID)), slog.String("provider_name", observe.SafeLabel(owner.Provider)), slog.String("credential_key", observe.SafeLabel(owner.CredentialKey)), slog.String("request_id", safeRequestID(requestID))}
}

func (d *Driver) logMemory(ctx context.Context, event string, owner tokenregistry.Owner, profileID, requestID, memoryState string, err error) {
	if d.options.Logger == nil {
		return
	}
	attrs := resolveIdentityAttrs(storage.Owner{Workspace: owner.Workspace, ProviderID: owner.ProviderID, Provider: owner.Provider, CredentialKey: owner.CredentialKey}, requestID)
	attrs = append(attrs, slog.String("profile_id", observe.SafeLabel(profileID)), slog.String("stage", "memory_token_resolve"), slog.String("input_phase", "memory_binding_lookup"), slog.String("memory_binding", "matched"), slog.Bool("fallback", false), slog.String("resolve_path", "memory_binding"))
	switch memoryState {
	case "missing", "expired", "valid":
		attrs = append(attrs, slog.String("memory_state_at_lookup", memoryState))
	}
	level := slog.LevelDebug
	code := codes.OK
	if err != nil {
		level = slog.LevelWarn
		code = status.Code(memoryTokenError(err))
		attrs = append(attrs, slog.String("error_category", memoryTokenCategory(err)))
		// Only the sanitized typed status propagated by the Vault classifier qualifies.
		// A token-endpoint error or a plain NotFound does not imply Vault HTTP 404.
		if httpStatus := backend.ReadStatus(err); httpStatus != 0 {
			attrs = append(attrs, slog.Int("upstream_vault_http_status", httpStatus))
		}
	}
	attrs = append(attrs, slog.String("grpc_code", code.String()))
	d.options.Logger.LogAttrs(ctx, level, "private_key_jwt "+event, attrs...)
}

func (d *Driver) logOrdinaryResolveFailure(ctx context.Context, owner storage.Owner, requestID string, ref backend.Reference, batchSize int, binding string, err error) {
	if d.options.Logger == nil {
		return
	}
	attrs := resolveIdentityAttrs(owner, requestID)
	fallback := binding == "unmatched"
	path := "hcv_direct"
	if fallback {
		path = "hcv_fallback"
	}
	if httpStatus := backend.ReadStatus(err); httpStatus != 0 {
		path = "vault_direct"
		if fallback {
			path = "vault_fallback"
		}
		attrs = append(attrs, slog.Int("vault_http_status", httpStatus))
	}
	attrs = append(attrs, slog.String("stage", "ordinary_hcv_read"), slog.String("input_phase", "ordinary_resolver"), slog.String("memory_binding", binding), slog.Bool("fallback", fallback), slog.String("resolve_path", path), slog.String("grpc_code", status.Code(rpcError(err)).String()), slog.Int("batch_size", batchSize), slog.String("failure_scope", "batch"))
	attrs = append(attrs, observe.ReferenceAttrs(ref, true)...)
	for _, attr := range observe.ReadFailureAttrs(err) {
		if attr.Key != "http_status" {
			attrs = append(attrs, attr)
		}
	}
	d.options.Logger.LogAttrs(ctx, slog.LevelWarn, "credential HCV resolve failed", attrs...)
}

func (d *Driver) logHandleResolveFailure(ctx context.Context, owner storage.Owner, requestID string, err error) {
	if d.options.Logger == nil {
		return
	}
	attrs := resolveIdentityAttrs(owner, requestID)
	attrs = append(attrs, slog.String("stage", "handle_store"), slog.String("input_phase", "stored_handle_lookup"), slog.String("memory_binding", "not_checked"), slog.Bool("fallback", false), slog.String("grpc_code", status.Code(err).String()))
	d.options.Logger.LogAttrs(ctx, slog.LevelWarn, "credential handle resolve failed", attrs...)
}
