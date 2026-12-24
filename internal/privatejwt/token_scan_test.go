package privatejwt

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/gateway"
)

func TestTokenScanBeforeSkipOrRetryUsesReplicaSnapshot(t *testing.T) {
	now := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, state string
		shared      *sharedOutput
		skip        bool
	}{
		{name: "missing_waiting_retry", state: "missing", shared: &sharedOutput{}},
		{name: "valid_skip", state: "valid", shared: &sharedOutput{token: "TOKEN-VALUE-CANARY", tokenDigest: "DIGEST-CANARY", expiresAt: now.Add(time.Minute), refreshAt: now.Add(30 * time.Second)}, skip: true},
		{name: "expired_waiting_retry", state: "expired", shared: &sharedOutput{token: "TOKEN-VALUE-CANARY", tokenDigest: "DIGEST-CANARY", expiresAt: now, refreshAt: now.Add(-30 * time.Second)}},
		{name: "instance_expiry_without_shared_deadline", state: "valid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			reader := &fakeControllerReader{values: []string{"KEY-VALUE-CANARY"}}
			c, err := NewController(nil, nil, reader, nil, slog.New(slog.NewJSONHandler(&logs, nil)), nil)
			if err != nil {
				t.Fatal(err)
			}
			c.now = func() time.Time { return now }
			key := instanceKey{workspace: "team-a", providerID: "provider-1", credentialKey: "entra_token"}
			inst := instance{contract: Contract{ProfileID: "entra-profile", CredentialName: "entra_token", CredentialKey: "ACCESS_TOKEN", Fingerprint: "FINGERPRINT-CANARY"}, registration: Registration{SourceMode: "vault", PrivateKeyRef: "hcv:secret/data/private#KEY-VALUE-CANARY", AccessTokenRef: "hcv:secret/data/output#TOKEN-VALUE-CANARY", RefreshBefore: 10 * time.Second, SourcePollInterval: time.Minute}, target: gateway.Target{ProviderName: "entra"}, tokenDigest: "DIGEST-CANARY", publishedTokenDigest: "DIGEST-CANARY", expiresAt: now.Add(time.Hour), publishedExpiresAt: now.Add(time.Hour), sourceCheckedAt: now}
			if !tc.skip {
				inst.retryAt = now.Add(time.Hour)
			}
			c.instances[key] = &inst
			if tc.shared != nil {
				c.sharedOutputs[identityKey(key.workspace, inst.contract, inst.registration)] = *tc.shared
			}
			before := inst
			// Two scheduled calls both log, including the early-return branches.
			for i := 0; i < 2; i++ {
				copy := inst
				c.refreshInstance(t.Context(), key, &copy)
			}
			if reader.calls != 0 {
				t.Fatal("scan caused a key read")
			}
			if inst.tokenDigest != before.tokenDigest || !inst.expiresAt.Equal(before.expiresAt) || !inst.retryAt.Equal(before.retryAt) {
				t.Fatal("scan mutated runtime state")
			}
			records := lifecycleRecords(t, &logs)
			if len(records) != 2 {
				t.Fatalf("expected one scan per call: %s", logs.String())
			}
			for _, r := range records {
				for k, want := range map[string]any{"msg": "private_key_jwt token_scan", "level": "INFO", "snapshot_scope": "replica_local", "token_state": tc.state, "scanned_at": now.Format(time.RFC3339Nano), "workspace": "team-a", "provider_id": "provider-1", "provider_name": "entra", "profile_id": "entra-profile", "credential_name": "entra_token", "credential_key": "ACCESS_TOKEN", "source_mode": "vault"} {
					if r[k] != want {
						t.Fatalf("incorrect %s: %v", k, r)
					}
				}
				if tc.state == "missing" {
					if _, ok := r["expires_at"]; ok {
						t.Fatal("invented missing-token expiry")
					}
					if _, ok := r["next_refresh_at"]; ok {
						t.Fatal("invented refresh time")
					}
				} else {
					expiry := inst.expiresAt
					if tc.shared != nil {
						expiry = tc.shared.expiresAt
					}
					if r["expires_at"] != expiry.Format(time.RFC3339Nano) {
						t.Fatal("did not use actual local shared expiry")
					}
					if tc.shared != nil {
						if r["next_refresh_at"] != tc.shared.refreshAt.Format(time.RFC3339Nano) {
							t.Fatal("did not use actual shared refresh time")
						}
					} else if _, ok := r["next_refresh_at"]; ok {
						t.Fatal("invented refresh deadline")
					}
				}
			}
			for _, secret := range []string{"KEY-VALUE-CANARY", "TOKEN-VALUE-CANARY", "DIGEST-CANARY", "FINGERPRINT-CANARY", "hcv:", "https://", `"field":`, `"mount":`} {
				if strings.Contains(logs.String(), secret) {
					t.Fatalf("scan leaked %s", secret)
				}
			}
		})
	}
}

func TestPeriodicScanLogsEverySharedCredentialWithoutRefreshing(t *testing.T) {
	f := newRefreshFixture(t, 2*time.Minute, 30*time.Second, 2)
	// The common fixture polls every 1ns; establish a profile with a real skip window.
	f.g.profile.Annotations[credentialAnnotation("access_token", "source_poll_interval")] = "1m"
	f.reconcile()
	var logs bytes.Buffer
	f.c.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	priorCalls := f.calls.Load()
	priorUpdates := len(f.g.updates)
	reader := f.c.reader.(*fakeControllerReader)
	reader.mu.Lock()
	priorReads := reader.calls
	reader.mu.Unlock()
	f.advance(time.Second)
	f.reconcile()
	count := 0
	providers := map[string]bool{}
	state := f.state()
	for _, r := range lifecycleRecords(t, &logs) {
		if r["msg"] != "private_key_jwt token_scan" {
			continue
		}
		count++
		providers[r["provider_id"].(string)] = true
		if r["level"] != "INFO" || r["token_state"] != "valid" || r["expires_at"] != state.expiresAt.Format(time.RFC3339Nano) || r["scanned_at"] != f.c.now().Format(time.RFC3339Nano) {
			t.Fatal(r)
		}
	}
	reader.mu.Lock()
	reads := reader.calls
	reader.mu.Unlock()
	if strings.Contains(logs.String(), "unchanged-key") || strings.Contains(logs.String(), "token-2") {
		t.Fatal("scan leaked a runtime value")
	}
	if count != 2 || len(providers) != 2 || f.calls.Load() != priorCalls || len(f.g.updates) != priorUpdates || reads != priorReads {
		t.Fatalf("scans=%d providers=%d mint=%d/%d updates=%d/%d reads=%d/%d logs=%s", count, len(providers), f.calls.Load(), priorCalls, len(f.g.updates), priorUpdates, reads, priorReads, logs.String())
	}
}
