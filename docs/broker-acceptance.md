# Test Broker-only HCV

Use synthetic data and isolated identities. All `hcv:` locators require an
explicit configured workspace Broker binding. There is no registration endpoint,
field allowlist, default role, projected Vault-login token or files-backed HCV.

Run the offline checks from the repository root:

```sh
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
make fmt-check check chart-check test-integration
```

The [chart regression](../scripts/test-broker-chart.sh) verifies that the exact
chart omits retired keys and rejects them in values. It checks enabled Broker
and managed-only deployments, narrow TokenRequest identity mounts, mTLS and
storage hardening. The [workspace resolver tests](../internal/tenants/broker_test.go)
verify document-wide sibling fields, seeded path denial and in-flight close
invalidation. Driver tests verify canonical syntax, transforms, exact stored
owners/handles, no-Broker denial, synthetic-output exclusion/coexistence and expiry.

For live acceptance, create a new disposable kind cluster with a TLS Vault,
real TokenRequest/TokenReview, separate namespace/SA-bound roles, and explicit
KV data-path grants. Use only the immutable candidate commit, its exact chart,
and the unmodified official v0.1.11 Gateway/Supervisor. With `checkInterval: 0s`
request caching needs no operator connection. Test positive checks separately
with the native stable-placeholder Profile and local Gateway operator mTLS.
Do not post-render authentication keys away. Confirm that emitted configuration
contains the expected `tenant.workspaces` list and no retired configuration keys.

Verify own-role reads of every selected sibling field, seeded denied documents,
cross-workspace access, wrong namespace/SA/role/audience and absent workspace.
Canonical Store may succeed for a role-denied document; the actual Resolve must
return PermissionDenied with no value. A Vault KV ACL grants a whole document,
not per-field isolation. Exercise real ACL revocation separately from cached
ordinary requests, whose configured TTL is an explicit observation window.
Due PKJWT signing-key reads must observe fresh denial without stale fallback.

For ordinary HCV, change only a Vault field A→B and request a fresh Resolve.
With request TTL zero it must return B; with a positive TTL test the original
fixed deadline before expecting B. An already-running application may retain A:
With checks disabled there is no background notification. For positive checks,
start a process with native stable placeholders before rotating A→B; verify
same-process current resolution, same-value dedup, strict failure/no mutation,
cold normal-delivery recovery and separate accepted/applied receipts.

Check that an unrelated workspace write during Resolve preserves the observation.
Remove one Provider key while keeping it in the Profile and confirm that a failed
old source does not block rotation of the remaining key. See the
[snapshot tests](../internal/active/provider_batch_test.go). The
[observer tests](../internal/active/controller_test.go) exercise real Driver/cache
paths against fake metadata/delivery APIs; they do not replace a live stock
Gateway test or prove HA. Historical hints can poll/nudge unnecessarily or miss
an unknown current reference; metadata-only mutation never writes an old value.
Do not claim same-process rotation acceptance from a successful Resolve alone.
Test PKJWT outputs independently from
ordinary HCV, including owner isolation, same-string changed-expiry refresh,
old-token hard expiry, mint failures and strict signing-source denial. Report
bounded sample counts and errors; do not infer instantaneous runtime revocation
or production availability from a finite isolated test.

The optional `TestLiveBrokerGateway` integration test requires an explicitly
configured synthetic Gateway and test-only operator certificate. A skipped live
test means it did not run. Keep ordinary and operator certificate checks separate,
clean all owned resources and never use production credentials.
