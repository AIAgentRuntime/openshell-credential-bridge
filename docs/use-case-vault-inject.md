# Test provider refresh in a disposable environment

**Development only.** This walkthrough creates a temporary Vault with administrative access. For an existing read-only Vault and a mounted file, follow the [staging guide](vault-files.md).

This walkthrough creates a clean tenant environment with one Gateway and two
workspaces, then verifies the Bridge tenant API (`PUT`/`GET /api/v1/tenants`,
`GET /api/v1/values`) and Vault inject by hand. All hostnames, image
registries, tokens, CA files and secret values below are placeholders.

## Target architecture

Example names used in this document:

| Placeholder | Example | Meaning |
| --- | --- | --- |
| `$TENANT` | `example` | tenant prefix used in namespace labels |
| `$GW_NS` | `example-os-gw` | namespace for the Gateway, Bridge and test Vault |
| `$GW_RELEASE` | `example-os-gw` | Helm release / Gateway resource prefix |
| `$GATEWAY_SVC` | `example-os-gw-openshell` | Gateway StatefulSet, Pod and Service name prefix (`${GW_RELEASE}-openshell`) |
| `$GATEWAY_SA` | `example-os-gw-openshell` | Gateway Pod service account |
| `$WS1` | `example-os-rt` | primary test workspace and its namespace |
| `$WS2` | `example-os-rt2` | second test workspace and its namespace |
| `$BRIDGE_IMAGE` | `<registry>/credential-bridge-go:<tag>` | Bridge image built from this repo |
| `$VAULT_ADDR` | `https://ocbvault.${GW_NS}.svc.cluster.local:8200` | Vault endpoint reachable from the Bridge |

```
namespace $GW_NS         -> Gateway Pod (gateway container + credential-bridge sidecar)
                          -> test Vault service ocbvault
namespace $WS1 (label openshell.ai/workspace=true) -> Gateway workspace $WS1
namespace $WS2 (label openshell.ai/workspace=true) -> Gateway workspace $WS2
```

The Gateway runs in `operator` workspace mode: a namespace is eligible as a
workspace only when it carries the `openshell.ai/workspace=true` label. The
Gateway namespace itself must not carry that label.

```sh
export TENANT=example
export GW_NS=example-os-gw
export GW_RELEASE=example-os-gw
export GATEWAY_SVC=example-os-gw-openshell
export GATEWAY_SA=example-os-gw-openshell
export WS1=example-os-rt
export WS2=example-os-rt2
export BRIDGE_IMAGE='<registry>/credential-bridge-go:<tag>'
export VAULT_ADDR="https://ocbvault.${GW_NS}.svc.cluster.local:8200"
```

Tools: Helm 3, `kubectl`, a Vault CLI (or Vault HTTP API), and an OpenShell
CLI that can talk to the Gateway with client mTLS.

## 1. Create namespaces

```sh
kubectl create ns "$GW_NS"
kubectl create ns "$WS1"
kubectl label ns "$WS1" openshell.ai/workspace=true platform.io/tenant="$TENANT"
kubectl create ns "$WS2"
kubectl label ns "$WS2" openshell.ai/workspace=true platform.io/tenant="$TENANT"
```

Keep the Gateway namespace unlabelled: `kubectl get ns "$GW_NS" --show-labels`
must not show `openshell.ai/workspace=true`.

## 2. Prepare the test Vault

For a disposable local test, run Vault dev mode with TLS inside `$GW_NS` (in
production, point the Bridge at an existing Vault and skip the dev deployment).

```sh
kubectl -n "$GW_NS" create sa ocbvault-reviewer
kubectl create clusterrolebinding "${GW_NS}-ocbvault-reviewer" \
  --clusterrole=system:auth-delegator \
  --serviceaccount="${GW_NS}:ocbvault-reviewer"
```

Deploy `ocbvault` (image `hashicorp/vault:1.20.1`) with an `emptyDir` mounted
at `/tmp/vdevtls`, `VAULT_DISABLE_MLOCK=true`, and args:

```
server -dev -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 \
  -dev-tls -dev-tls-cert-dir=/tmp/vdevtls \
  -dev-tls-san=ocbvault.${GW_NS}.svc \
  -dev-tls-san=ocbvault.${GW_NS}.svc.cluster.local \
  -dev-tls-san=localhost -dev-tls-san=127.0.0.1
```

Pass each `-dev-tls-san` separately (a comma-separated value is treated as one
DNS name). Expose it as Service `ocbvault` port `8200` and copy the generated
CA into a ConfigMap:

```sh
kubectl -n "$GW_NS" exec deploy/ocbvault -- cat /tmp/vdevtls/vault-ca.pem > /tmp/vault-ca.pem
kubectl -n "$GW_NS" create configmap ocbvault-ca --from-file=ca.crt=/tmp/vault-ca.pem
```

Inside the Vault Pod, configure Kubernetes auth, policies, roles and test
secrets (values `v1` are synthetic). The dev server listens with TLS on 8200:

```sh
export VAULT_ADDR=https://127.0.0.1:8200
export VAULT_CACERT=/tmp/vdevtls/vault-ca.pem
export VAULT_TOKEN=root
```

```sh
vault auth enable kubernetes
vault write auth/kubernetes/config \
  kubernetes_host="https://kubernetes.default.svc:443" \
  disable_iss_validation=true

for name in "${GW_RELEASE}" "${WS1}" "${WS2}"; do
  printf 'path "secret/data/%s/*" { capabilities = ["read"] }\n' "$name" > "/tmp/${name}.hcl"
  vault policy write "$name" "/tmp/${name}.hcl"
  vault write "auth/kubernetes/role/${name}" \
    bound_service_account_names="${GATEWAY_SA}" \
    bound_service_account_namespaces="${GW_NS}" \
    audience="https://kubernetes.default.svc.cluster.local" \
    token_ttl=1h policies="$name"
done

vault kv put "secret/${WS1}/app/db" password=v1
vault kv put "secret/${WS2}/app/db" password=v1
```

The Gateway Pod's projected Vault JWT uses the audience configured by the
Bridge chart (`vault.auth.jwtAudience`); keep the role audience equal to it.

## 3. Install the Bridge

Create the KEK (exactly 32 raw bytes) and the admin API bearer token:

```sh
openssl rand 32 > /tmp/kek.raw
openssl rand -hex 32 > /tmp/admin-token.txt
kubectl -n "$GW_NS" create secret generic example-bridge-kek --from-file=kek=/tmp/kek.raw
kubectl -n "$GW_NS" create secret generic example-bridge-admin --from-file=token=/tmp/admin-token.txt
```

`bridge-values.yaml` (substitute placeholders):

```yaml
vault:
  address: "https://ocbvault.example-os-gw.svc.cluster.local:8200"
  allowedPrefixes:
    - mount: secret
      prefix: example-os-rt/
    - mount: secret
      prefix: example-os-rt2/
  auth:
    role: example-os-gw
    jwtAudience: https://kubernetes.default.svc.cluster.local
  tls:
    existingConfigMap: ocbvault-ca
    key: ca.crt

gateway:
  workloadName: example-os-gw-openshell
  containerName: openshell-gateway
  fsGroup: 65532

gatewayClient:
  # Client-mTLS Secret created after the Gateway chart issues its CA.
  target: https://127.0.0.1:8080
  existingSecret: bridge-gateway-client-tls
  serverCA: {}
  serverName: localhost
  timeout: 5s

vaultInject:
  enabled: true

storage:
  allowManaged: true
  encryption:
    existingSecret: example-bridge-kek

tenant:
  admin:
    existingSecret: example-bridge-admin
    tokenKey: token
    address: 127.0.0.1:9092

driver:
  image:
    repository: <registry>/credential-bridge-go
    tag: <tag>
```

Install the Bridge chart once with initialization enabled, then disable the
initialization job for ordinary operation:

```sh
export BRIDGE_CHART=./charts/openshell-credential-bridge
helm3 -n "$GW_NS" upgrade --install bridge "$BRIDGE_CHART" \
  -f bridge-values.yaml --set storage.initialize=true --wait --wait-for-jobs --timeout 240s
helm3 -n "$GW_NS" upgrade bridge "$BRIDGE_CHART" \
  -f bridge-values.yaml --set storage.initialize=false --wait --timeout 120s
```

## 4. Install the Gateway with the Bridge sidecar

Install the Gateway chart through the Bridge chart's post-renderer. Helm 4
does not run executable post-renderers, so use Helm 3 and make sure `helm`
inside the script is Helm 3 too:

```sh
mkdir -p /tmp/helm3-bin
ln -sf "$(command -v helm3)" /tmp/helm3-bin/helm
PATH=/tmp/helm3-bin:$PATH helm3 -n "$GW_NS" upgrade --install "$GW_RELEASE" "$GATEWAY_CHART" \
  -f gateway-values.yaml \
  --post-renderer "$BRIDGE_CHART/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge \
  --post-renderer-args "$BRIDGE_CHART" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml \
  --timeout 6m
```

`gateway-values.yaml` must select the `credential-bridge` UDS driver (for
example `openshell.gateway.credential_drivers: [credential-bridge]` with
`openshell.credential_drivers.credential-bridge.transport: uds` and its socket
path), enable operator workspace mode
(`openshell.ai/workspace=true`), and keep the OIDC/CA settings your Gateway
needs.

Wait for the chart's CA Secret (`openshell-ca-tls` in `$GW_NS`), then issue
the operator client certificate used by the Bridge and CLI:

```sh
W=$(mktemp -d)
kubectl -n "$GW_NS" get secret openshell-ca-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > "$W/ca.crt"
kubectl -n "$GW_NS" get secret openshell-ca-tls -o jsonpath='{.data.tls\.key}' | base64 -d > "$W/ca.key"
openssl genrsa -out "$W/tls.key" 2048
openssl req -new -key "$W/tls.key" -subj "/OU=openshell-admin/CN=credential-bridge-inject" -out "$W/tls.csr"
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n' > "$W/ext.cnf"
openssl x509 -req -in "$W/tls.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial \
  -out "$W/tls.crt" -days 365 -extfile "$W/ext.cnf"
kubectl -n "$GW_NS" create secret generic bridge-gateway-client-tls \
  --from-file=tls.crt="$W/tls.crt" --from-file=tls.key="$W/tls.key" --from-file=ca.crt="$W/ca.crt"
```

Confirm the Pod is ready (`2/2`):

```sh
kubectl -n "$GW_NS" get pod "${GATEWAY_SVC}-0"
kubectl -n "$GW_NS" logs "pod/${GATEWAY_SVC}-0" -c credential-bridge --tail=20
```

Expected: `credential driver ready` and no repeating `vault retry scheduled`.

## 5. Create workspaces, profile and providers

Point the OpenShell CLI at the Gateway via client mTLS. Put the certificate
files under `<config>/openshell/gateways/<name>/mtls/` with a `metadata.json`
whose endpoint uses the hostname in the server certificate (use `localhost`
when port-forwarding, because the chart's server certificate has a `localhost`
SAN, not a `127.0.0.1` IP SAN):

```sh
kubectl -n "$GW_NS" port-forward "svc/${GATEWAY_SVC}" 18090:8080 &
export GW_ALIAS=t00000-os
export OPENSHELL_GATEWAY="$GW_ALIAS"
export CLI=/path/to/openshell

"$CLI" --gateway "$GW_ALIAS" workspace create --name "$WS1"
"$CLI" --gateway "$GW_ALIAS" workspace create --name "$WS2"
"$CLI" --gateway "$GW_ALIAS" workspace list
```

Import a minimal custom profile with a `stable_placeholder` credential, then
create one provider in each workspace. The reference is
`hcv:<mount>/data/<logical-path>#<key>`.

```yaml
# bridgeprobe-profile.yaml
id: bridgeprobe
display_name: Bridge Probe
description: vault inject probe
category: other
credentials:
  - name: DB_PASSWORD
    description: test password
    env_vars: [DB_PASSWORD]
    required: true
    auth_style: bearer
    header_name: authorization
    stable_placeholder: true
endpoints: []
```

```sh
for ws in "$WS1" "$WS2"; do
  "$CLI" --gateway "$GW_ALIAS" --workspace "$ws" profile import -f bridgeprobe-profile.yaml
  "$CLI" --gateway "$GW_ALIAS" --workspace "$ws" provider create \
    --name app-provider --type bridgeprobe \
    --credential "DB_PASSWORD=hcv:secret/data/${ws}/app/db#password"
  "$CLI" --gateway "$GW_ALIAS" --workspace "$ws" provider get app-provider
done
```

Expected: each provider exists (initially `Resource version: 1`).

## 6. Manual PUT/GET verification

### 6.1 PUT tenant mappings

Forward the Bridge admin listener (inside the Pod on `127.0.0.1:9092`, so use
`kubectl port-forward -c credential-bridge` or a Pod port-forward):

```sh
kubectl -n "$GW_NS" port-forward "pod/${GATEWAY_SVC}-0" 19092:9092 &
export ADMIN_URL=http://127.0.0.1:19092
export ADMIN_TOKEN=$(kubectl -n "$GW_NS" get secret example-bridge-admin \
  -o jsonpath='{.data.token}' | base64 -d)
```

Prepare the full tenant set. `PUT` replaces the whole set, so include every
workspace you want to keep. Each mapping entry's `inject` list names the
Gateway provider and credential to refresh when that Vault field changes.

```sh
cat > tenants.json <<'JSON'
[
  {
    "namespace": "example-os-rt",
    "sa": "example-os-gw-openshell",
    "role": "example-os-rt",
    "mapping": [
      {
        "key": "password",
        "path": "/v1/secret/data/example-os-rt/app/db",
        "rotation": "5s",
        "inject": [{"provider": "app-provider", "credential": "DB_PASSWORD"}]
      }
    ]
  },
  {
    "namespace": "example-os-rt2",
    "sa": "example-os-gw-openshell",
    "role": "example-os-rt2",
    "mapping": [
      {
        "key": "password",
        "path": "/v1/secret/data/example-os-rt2/app/db",
        "rotation": "5s",
        "inject": [{"provider": "app-provider", "credential": "DB_PASSWORD"}]
      }
    ]
  }
]
JSON

curl -sS -o /tmp/put.out -w '%{http_code}\n' \
  -X PUT "$ADMIN_URL/api/v1/tenants" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  --data-binary @tenants.json
```

Expected: `204`. A missing/wrong bearer token returns `401`.

### 6.2 GET tenant configuration (tokens redacted)

```sh
curl -sS "$ADMIN_URL/api/v1/tenants" \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq .
```

Expected: both namespaces, their roles, mapping entries and `inject` targets.
No `token` field is returned.

### 6.3 GET in-memory values and provider versions

```sh
curl -sS "$ADMIN_URL/api/v1/values" \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq .
```

Expected after the first rotation:

```json
{"example-os-rt":{"password":"v1"},"example-os-rt2":{"password":"v1"}}
```

Check that the initial `vault inject` push reached the Gateway:

```sh
kubectl -n "$GW_NS" logs "pod/${GATEWAY_SVC}-0" -c credential-bridge \
  --tail=200 | grep 'vault inject provider updated'
"$CLI" --gateway "$GW_ALIAS" --workspace "$WS1" provider get app-provider | grep 'Resource version'
"$CLI" --gateway "$GW_ALIAS" --workspace "$WS2" provider get app-provider | grep 'Resource version'
```

Expected: two `vault inject provider updated` lines (one per workspace) and both
providers at `Resource version` >= 2. There must be no
`vault inject update failed` lines.

### 6.4 Change Vault and verify propagation

Change only the first workspace's Vault field:

```sh
kubectl -n "$GW_NS" exec deploy/ocbvault -- \
  env VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/tmp/vdevtls/vault-ca.pem VAULT_TOKEN=root \
  vault kv put "secret/${WS1}/app/db" password=v2
```

Wait one rotation interval (for example 8s for `rotation: 5s`), then repeat
the GET and provider checks:

```sh
curl -sS "$ADMIN_URL/api/v1/values" -H "Authorization: Bearer $ADMIN_TOKEN" | jq .
kubectl -n "$GW_NS" logs "pod/${GATEWAY_SVC}-0" -c credential-bridge --tail=50 | grep 'vault inject'
"$CLI" --gateway "$GW_ALIAS" --workspace "$WS1" provider get app-provider | grep 'Resource version'
"$CLI" --gateway "$GW_ALIAS" --workspace "$WS2" provider get app-provider | grep 'Resource version'
```

Expected:

- values: `WS1` has `password: v2`, `WS2` still `password: v1`;
- bridge log: another `vault inject provider updated` for `WS1`, no failures;
- provider `WS1` resource version increased; provider `WS2` unchanged.

### 6.5 Optional isolation checks

- `curl -sS -o /dev/null -w '%{http_code}\n' "$ADMIN_URL/api/v1/values"` without
  the bearer token: expected `401`.
- `vault kv put secret/${WS2}/app/db password=v2-changed` must not change
  `WS1`'s values; each workspace has its own Vault role and allowed prefix.
- Storing an `hcv:` reference under a path outside the tenant prefixes is
  rejected by the Bridge (`PermissionDenied`) even before Vault is contacted.

Stop the port-forwards started above when finished.

## Observed acceptance result

The same sequence was run on a two-node Kubernetes cluster with the Gateway
chart and an in-namespace Vault dev TLS server (all placeholders above were
filled with the test tenant):

| Check | Result |
| --- | --- |
| Gateway Pod | `2/2 Running`, image built from the current branch |
| Workspaces | `default`, `example-os-rt`, `example-os-rt2` Active |
| `PUT /api/v1/tenants` | `204` |
| `GET /api/v1/values` after first rotation | both workspaces `password: v1` |
| Initial inject | one `vault inject provider updated` per workspace; no failure logs |
| Vault `WS1` changed to `v2` | `GET /api/v1/values` shows `WS1: v2`, `WS2: v1`; `WS1` provider version `2 -> 3`, `WS2` stays `2` |
| Old environment | removed; unrelated Vault fixture untouched |

Repeat this walkthrough with your own tenant, registry and Vault values; no
secret or cluster-specific address is required in the repository.
