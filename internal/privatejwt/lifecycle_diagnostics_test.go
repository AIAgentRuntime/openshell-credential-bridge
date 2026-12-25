package privatejwt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	datamodel "github.com/AIAgentRuntime/openshell-credential-bridge/gen/datamodel/v1"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
	"google.golang.org/protobuf/types/known/durationpb"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func lifecycleRecords(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var result []map[string]any
	d := json.NewDecoder(strings.NewReader(logs.String()))
	for d.More() {
		var r map[string]any
		if err := d.Decode(&r); err != nil {
			t.Fatal(err)
		}
		result = append(result, r)
	}
	for _, secret := range []string{"KEY-VALUE-CANARY", "TOKEN-VALUE-CANARY", "DIGEST-CANARY", "POLICY-CANARY", "https://unsafe.example", "hcv:", `"supervisor_applied":true`} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("secret or fake application in logs: %s", secret)
		}
	}
	return result
}
func lifecycleEvent(t *testing.T, logs *bytes.Buffer, name string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, r := range lifecycleRecords(t, logs) {
		if r["msg"] == "private_key_jwt "+name {
			found = r
		}
	}
	if found == nil {
		t.Fatalf("missing event %s: %s", name, logs.String())
	}
	return found
}

type receiptDiagnosticGateway struct {
	*fakeControllerGateway
	publication gateway.Publication
	err         error
}

func (g *receiptDiagnosticGateway) PublishGenerationResult(ctx context.Context, target gateway.Target, expiry time.Time) (gateway.Publication, error) {
	if g.err != nil {
		return gateway.Publication{}, g.err
	}
	err := g.fakeControllerGateway.PublishGeneration(ctx, target, expiry)
	return g.publication, err
}
func TestLifecycleExpiryReuseRefreshAndDelivery(t *testing.T) {
	var logs bytes.Buffer
	now := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	base := &fakeControllerGateway{providers: []*datamodel.Provider{testProvider("provider-1", "entra")}, profile: testProfile()}
	base.profile.Credentials[0].Refresh.RefreshBefore = durationpb.New(10 * time.Second)
	base.profile.Annotations[credentialAnnotation("access_token", "private_key_ref")] = "hcv:kv/team/data/entra/client#ado_key.key"
	g := &receiptDiagnosticGateway{fakeControllerGateway: base, publication: gateway.Publication{MutationID: "mutation-1", ResourceVersion: 8, TargetReceiptCount: 18}}
	for i := 0; i < 18; i++ {
		g.publication.Targets = append(g.publication.Targets, gateway.DeliveryTarget{SandboxID: fmt.Sprintf("sandbox-id-%d", i), Sandbox: fmt.Sprintf("sandbox-%d", i), ReceiptID: fmt.Sprintf("receipt-%d", i)})
	}
	g.publication.Targets[1].Sandbox = "https://unsafe.example/?token=TOKEN-VALUE-CANARY"
	c, err := NewController(nil, []Workspace{{Name: "team-a", PollInterval: time.Second, Gateway: g}}, &fakeControllerReader{values: []string{"KEY-VALUE-CANARY"}}, nil, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), nil)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() time.Time { return now }
	c.retryJitter = func(d time.Duration) time.Duration { return d }
	fail := false
	c.minterFactory = func(Contract) (Minter, error) {
		return refreshMinterFunc(func(context.Context, string) (Token, error) {
			if fail {
				return Token{}, errors.New("https://unsafe.example/TOKEN-VALUE-CANARY")
			}
			return Token{AccessToken: "TOKEN-VALUE-CANARY", ExpiresAt: now.Add(30 * time.Second)}, nil
		}), nil
	}
	reconcile := func() { c.reconcileWorkspace(t.Context(), c.workspaces[0]) }
	reconcile()
	start := lifecycleEvent(t, &logs, "token_exchange_started")
	for k, want := range map[string]any{"old_token_state": "missing", "mount": "kv/team", "logical_path": "entra/client", "field": "ado_key.key", "assertion_algorithm": "RS256", "trigger": "reconcile", "credential_name": "access_token"} {
		if start[k] != want {
			t.Fatalf("wrong %s: %v", k, start)
		}
	}
	if _, ok := start["prior_expiry"]; ok {
		t.Fatal("invented expiry")
	}
	success := lifecycleEvent(t, &logs, "token_exchange_succeeded")
	if success["expires_at"] != now.Add(30*time.Second).Format(time.RFC3339Nano) || success["next_refresh_at"] != now.Add(20*time.Second).Format(time.RFC3339Nano) || success["token_action"] != "refreshed" {
		t.Fatal(success)
	}
	accepted := lifecycleEvent(t, &logs, "gateway_generation_publish_succeeded")
	if accepted["delivery_outcome"] != "accepted" || accepted["supervisor_applied_state"] != "not_observed" || accepted["targets_omitted"] != float64(2) {
		t.Fatal(accepted)
	}
	targets := accepted["delivery_targets"].([]any)
	if len(targets) != 16 || targets[0].(map[string]any)["sandbox_id"] != "sandbox-id-0" || targets[0].(map[string]any)["receipt_id"] != "receipt-0" || targets[1].(map[string]any)["sandbox"] != "redacted" {
		t.Fatal(targets)
	}
	logs.Reset()
	key := instanceKey{workspace: "team-a", providerID: "provider-1", credentialKey: "access_token"}
	if _, err := c.ensureToken(t.Context(), key, false, "memory_resolve"); err != nil {
		t.Fatal(err)
	}
	reused := lifecycleEvent(t, &logs, "token_memory_cache_hit")
	if reused["level"] != "DEBUG" || reused["token_action"] != "reused" || reused["old_token_state"] != "valid" || reused["expires_at"] != success["expires_at"] {
		t.Fatal(reused)
	}
	logs.Reset()
	now = now.Add(20 * time.Second)
	fail = true
	reconcile()
	failed := lifecycleEvent(t, &logs, "token_exchange_failed")
	if failed["old_token_state"] != "valid" || failed["prior_expiry"] != success["expires_at"] {
		t.Fatal(failed)
	}
	retry := lifecycleEvent(t, &logs, "token_refresh_failed")
	if retry["retry_at"] != now.Add(time.Second).Format(time.RFC3339Nano) || retry["retry_delay_ms"] != float64(1000) || retry["stage"] != "refresh_retry" {
		t.Fatal(retry)
	}
	logs.Reset()
	now = now.Add(11 * time.Second)
	fail = false
	reconcile()
	refreshed := lifecycleEvent(t, &logs, "token_exchange_succeeded")
	if refreshed["old_token_state"] != "expired" || refreshed["prior_expiry"] != success["expires_at"] {
		t.Fatal(refreshed)
	}
	logs.Reset()
	for _, tc := range []struct {
		err            error
		event, outcome string
	}{{gateway.ErrNoDelivery, "gateway_generation_publish_pending", "pending"}, {gateway.ErrUncertain, "gateway_generation_publish_failed", "failed"}} {
		g.err = tc.err
		state := *c.instances[key]
		c.publishGeneration(t.Context(), key, &state, now)
		event := lifecycleEvent(t, &logs, tc.event)
		if event["delivery_outcome"] != tc.outcome || event["supervisor_applied_state"] != "not_observed" {
			t.Fatal(event)
		}
	}
}
func TestOldTokenExpiryBoundaryAndUnobservedDelivery(t *testing.T) {
	now := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		expiry time.Time
		want   string
	}{{time.Time{}, "missing"}, {now.Add(time.Second), "valid"}, {now, "expired"}, {now.Add(-time.Second), "expired"}} {
		var logs bytes.Buffer
		c := &Controller{logger: slog.New(slog.NewJSONHandler(&logs, nil))}
		state := instance{tokenDigest: "DIGEST-CANARY", expiresAt: tc.expiry}
		c.logger.LogAttrs(t.Context(), slog.LevelInfo, "expiry", exchangeAttrs(state, "reconcile", now, nil)...)
		if lifecycleRecords(t, &logs)[0]["old_token_state"] != tc.want {
			t.Fatal(logs.String())
		}
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	logger.LogAttrs(t.Context(), slog.LevelInfo, "delivery", publicationAttrs(gateway.Publication{})...)
	if lifecycleRecords(t, &logs)[0]["delivery_outcome"] != "not_observed" {
		t.Fatal("fabricated acceptance")
	}
}
