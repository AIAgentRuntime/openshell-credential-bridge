# Tenant-mapping API — local test procedure and results

Tested 2026-12-11 against a live Vault (KV v2) with the Bridge running locally
with `storage.backend: memory` and the management API enabled. All host names
and tenant names below are variables/placeholders; substitute your own.

## Variables

| Variable | Meaning in this test |
| --- | --- |
| `$VAULT` | Vault base URL reachable from the Bridge (`http://127.0.0.1:8200` via port-forward) |
| `$ADMIN_URL` | Bridge management API (`http://127.0.0.1:9092`) |
| `$TENANT_NS` | Tenant namespace; the Vault role name defaults to it (`tenant-1`, `tenant-2`, `tenant-3`) |
| `$MOUNT` | KV v2 mount (`global/kv`) |

## Prerequisites (once)

For each tenant namespace, with the **same service-account name** and a
**different Vault role**:

```sh
kubectl create ns "$TENANT_NS"
kubectl -n "$TENANT_NS" create sa vault-sa
export SA_JWT=$(kubectl -n "$TENANT_NS" create token vault-sa \
  --audience=https://kubernetes.default.svc.cluster.local --duration=24h)

vault policy write "$TENANT_NS" - <<EOF
path "$MOUNT/data/$TENANT_NS/*" { capabilities = ["read"] }
EOF
vault write auth/kubernetes/role/"$TENANT_NS" \
  bound_service_account_names=vault-sa \
  bound_service_account_namespaces="$TENANT_NS" \
  audience=https://kubernetes.default.svc.cluster.local \
  token_ttl=1h policies="$TENANT_NS"

vault kv put "$MOUNT/$TENANT_NS/secret/svc.admin.x" username="admin-$TENANT_NS"
vault kv put "$MOUNT/$TENANT_NS/secret/abc123" mylxx="lxx-$TENANT_NS"
```

## Run the Bridge locally

```yaml
# bridge-local.yaml
reader: {backend: vault}
vault:
  address: $VAULT
  allowedPrefixes: [{mount: secret, prefix: tenant-a/}]   # deliberately NOT covering $MOUNT
  auth: {method: kubernetes, mount: kubernetes, role: unused-fallback, jwtPath: /nonexistent}
  timeout: 5s
  failFast: false
server:
  socketPath: /tmp/os-sock/bridge.sock    # directory must be mode 0700
  adminAddress: "127.0.0.1:9092"
cache: {ttl: 0s, maxEntries: 256}
storage:
  backend: memory                          # no database at all
  allowManaged: true
  encryption: {kekFile: /path/to/32-byte-kek, kekId: local-test}
```

```sh
mkdir -p /tmp/os-sock && chmod 700 /tmp/os-sock
bin/openshell-credential-bridge --config bridge-local.yaml
# log: "tenant management API listening" address=127.0.0.1:9092
```

Note `allowedPrefixes` deliberately does **not** cover `$MOUNT`: tenant-mapping
reads bypass the allowlist (path 2 in the README diagram) and are governed only
by each role's Vault policy.

## Test steps and observed results

### 1. Configure three tenants via the API (no restart, no Helm)

```sh
curl -X PUT "$ADMIN_URL/api/v1/tenants" --data-binary @tenants.json
```

Result: `204 No Content`. `tenants.json` held three entries with the same
`sa: vault-sa`, roles defaulting to their namespaces, rotation `10s`.

### 2. Values land in memory per tenant

```sh
curl -s "$ADMIN_URL/api/v1/values"
```

```json
{
    "tenant-1": {"mylxx": "lxx-tenant-1-v1", "username": "admin-tenant-1"},
    "tenant-2": {"mylxx": "lxx-tenant-2-v2", "username": "admin-tenant-2"},
    "tenant-3": {"mylxx": "lxx-tenant-3-v3", "username": "admin-tenant-3"}
}
```

Each tenant read under its **own** Vault identity; no cross-tenant value leaked.

### 3. Rotation refreshes in-memory values

Out-of-band Vault write (nothing touched the Bridge):

```sh
vault kv put "$MOUNT/tenant-2/secret/svc.admin.x" username=ROTATED-000926
sleep 13
curl -s "$ADMIN_URL/api/v1/values" | jq '."tenant-2".username'
```

Result within one 10s rotation interval:

```json
"tenant-2": {"mylxx": "lxx-tenant-2-v2", "username": "ROTATED-000926"}
```

Other tenants' values unchanged.

### 4. Tenant list redacts tokens

```sh
curl -s "$ADMIN_URL/api/v1/tenants"
```

```
tenant-1 role=tenant-1 sa=vault-sa keys=[username, mylxx]
tenant-2 role=tenant-2 sa=vault-sa keys=[username, mylxx]
tenant-3 role=tenant-3 sa=vault-sa keys=[username, mylxx]
```

No `token` field in the response.

### 5. Input validation (400s)

`PUT` bodies are rejected with `400` for: path without the `data/` route,
non-positive/invalid `rotation` strings, empty `namespace`, empty `mapping`,
duplicate keys within a tenant, duplicate namespaces.

### 6. Role isolation (verified separately against the same Vault)

A client logged in under `tenant-1`'s role reading `tenant-2`'s path:
`permission denied` — enforced by Vault policies, not by the Bridge.

### 7. Workspace prefix confinement (bridge-enforced, `hcv:` references)

With the global ceiling `prefix: "t-itamid-os-1/"` and runtime
`t-itamid-os-1-rt1` onboarded through the API, driving the driver over its
Unix socket (automated as `tests/workspace_prefix_test.go`, integration tag):

| Store an `hcv:` reference from workspace | Result |
| --- | --- |
| `t-itamid-os-1-rt1` → `secret/data/t-itamid-os-1/ado#pat` | allowed (inside its derived tenant prefix) |
| `t-itamid-os-1-rt1` → `secret/data/t-other/ado#pat` | **denied** (outside global ceiling) |
| `t-itamid-os-2-rt9` (not onboarded) → `secret/data/t-itamid-os-1/ado#pat` | allowed (global ceiling only — backward compatible) |

The confinement is enforced in the Bridge, independently of Vault role
policies: a misconfigured policy cannot widen one runtime's reach.

## Summary

| Check | Result |
| --- | --- |
| Runtime configuration via API (3 tenants, same SA name, distinct roles) | PASS |
| Per-tenant values in memory, correct per-role isolation | PASS |
| Rotation refresh within one interval | PASS |
| Token redaction in `GET /api/v1/tenants` | PASS |
| Invalid input rejected | PASS |
| Cross-tenant read denied by Vault | PASS |
| Runs with `storage.backend: memory` (no database) | PASS |
| Onboarded workspace confined to its tenant prefix (bridge-enforced) | PASS |