# OpenShell Credential Bridge

[![CI](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**中文**: [README.zh-CN.md](README.zh-CN.md) · **English**: README.en.md · **目录 / Contents**:
[前提](#prerequisites) · [安装](#install-on-kubernetes) · [用法](#usage) ·
[三条链路](#the-three-credential-flows) · [配置](#configuration-reference) ·
[本地开发](#local-development) · [故障排查](#troubleshooting)

The OpenShell Credential Bridge is an external credential driver for
[OpenShell v0.1.11](https://github.com/ai-openshell/openshell/tree/v0.1.11). The Gateway
loads one driver, `credential-bridge`, over a Unix socket in its Pod. Vault values are
fetched on demand and kept only in a bounded in-memory cache — they never enter the
Gateway database.

## What it does

A provider stores an **opaque reference** instead of a secret:

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

`hcv:<mount>/data/<logical-path>#<key>` is the KV v2 data path (without `/v1/`, including
`data/`) plus one top-level string field. When a sandbox needs the credential, the Gateway
asks the Bridge over the socket; the Bridge checks its allowlist, reads that one field from
Vault **as the workspace's own Vault identity**, and returns the value. Nothing is written
to disk, the Gateway database or the logs.

Three things you configure decide who may read what:

| Layer | Setting | What it guards |
| --- | --- | --- |
| Process-wide ceiling | `vault.allowedPrefixes` | Which mount/path pairs the driver will even attempt. A coarse pre-filter, not a tenant boundary. |
| Per-workspace identity | `vault.auth.roles` | One Vault role per workspace, so **Vault's own policies** enforce the boundary. See [Several workspaces](#several-workspaces-one-gateway). |
| Per-tenant narrowing | `PUT /api/v1/tenants` | An onboarded namespace may resolve only the prefixes derived from its own mappings. See [Tenant mappings](#tenant-mappings-runtime-api). |

## Choose your path

| I want to… | Go to |
| --- | --- |
| Try it on my machine, no cluster | [Local development](#local-development) |
| Install it into a real Gateway | [Install on Kubernetes](#install-on-kubernetes) |
| Understand the three credential flows | [How the paths relate](#the-three-credential-flows) |
| Read every setting | [Configuration reference](#configuration-reference) |
| Recover from a broken install | [Troubleshooting](#troubleshooting) |

## Prerequisites

You need all six before you install:

1. **A Gateway to patch.** Note its name, kind (Deployment or StatefulSet) and container
   name — the chart patches it by name via `gateway.workloadName` / `gateway.containerName`.
   The Bridge injects a **native sidecar**, so Kubernetes 1.29+ with native sidecars.
2. **Helm 3.** Not Helm 4: `--post-renderer` takes an executable path on Helm 3, and Helm 4
   resolves it only as a plugin (`plugin: {Name: … Type:postrenderer/v1} not found`).
3. **`kubectl`**, which the chart's post-renderer shells out to for `kustomize`.
4. **A KEK**: an existing Secret holding **exactly 32 raw random bytes**. The driver reads
   it with `io.ReadFull` into a 33-byte buffer, so hex, base64, a trailing newline or
   `--from-literal` all fail with `invalid credential encryption key`. Create it from a
   binary file: `kubectl -n openshell create secret generic my-kek --from-file=kek=/secure/kek`.
5. **A Vault Kubernetes auth role** (or a decision to use `reader.backend: files`), bound to
   the Gateway Pod's exact namespace and ServiceAccount, with the audience the chart projects
   (`vault.auth.jwtAudience`, `vault` by default), and KV v2 `read` under your allowed prefix
   only. No list, write or watch.
6. **One storage backend**: `sqlite` (default; a tenant-specific PVC), `postgres` (a DSN file
   mounted from a Secret) or `memory` (nothing on disk, state lost on restart). One active
   Gateway replica, no autoscaling.

For Bridge-managed `private_key_jwt` or `vaultInject` you additionally need a
client-mTLS Secret (`gatewayClient.existingSecret`) the Gateway accepts as an
authorized identity and `gateway.fsGroup` so the nonroot Bridge can read it. See
[Bridge-managed private_key_jwt](#bridge-managed-private_key_jwt) and
[Tenant mappings](#tenant-mappings-runtime-api).

## Install on Kubernetes

Two Helm commands, in this order. The chart never runs the driver itself — the driver runs
inside the Gateway Pod, which is why step 2 must re-render the Gateway through the post-renderer.

### 0. Write your values file

Start from `charts/openshell-credential-bridge/examples/bridge-values.yaml` and edit it:

```yaml
vault:
  address: https://vault.example.com:8200
  allowedPrefixes:
    - mount: secret
      prefix: tenant-a/          # trailing slash = whole directory
  auth:
    role: team-a-openshell       # an existing Vault role, bound to the Gateway's SA
    jwtAudience: vault
  tls:
    existingConfigMap: vault-ca  # only for a private CA; omit for public certs
    key: ca.crt

storage:
  allowManaged: true             # required for Gateway-generated credentials (SSH host keys, OAuth)
  encryption:
    existingSecret: tenant-a-bridge-kek   # the 32-byte KEK

gateway:
  workloadName: openshell        # your Gateway Deployment or StatefulSet
  containerName: openshell-gateway
```

Two traps: `vault.tls.existingConfigMap` is **mounted, not created** — the ConfigMap must
already exist in the Gateway's namespace. And quote `prefix: "*"`, `prefix: ""`; an unquoted
`*` is not a string in YAML.

### 1. Install the Bridge, and bootstrap an empty database once

```sh
chart=charts/openshell-credential-bridge
helm upgrade --install bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=true --wait --wait-for-jobs
```

`--init-storage` is the **only** step that writes the schema. Run it against a new, empty
database, then turn it back off so no later upgrade can re-run the Job:

```sh
helm upgrade bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=false
```

The Job mounts the config, the KEK and the SQLite PVC (or the Postgres DSN); it has no socket,
no ServiceAccount token and does not contact Vault. A `memory` backend needs no bootstrap.

**Do not** run this against a database that already holds handles. Normal startup deliberately
refuses a missing or wrong-schema database and a wrong KEK — that is the fail-closed design. If
you lose the database or the KEK, restore the matching backups; do not initialize a replacement
for a running tenant, and do not point a Gateway with existing handles at a fresh store.

### 2. Install the Gateway through the post-renderer

```sh
helm upgrade --install openshell oci://quay.io/ai-openshell/charts/openshell \
  --version 0.1.11 -n openshell \
  -f "$chart/examples/openshell-values.yaml" \
  --post-renderer "$chart/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$chart" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml
```

Read the arguments carefully — both forms are load-bearing:

- The Bridge values go as **`--post-renderer-args=-f --post-renderer-args=<file>`**, before the
  positional chart argument. A bare `-f` swallows the next token, and a positional after another
  positional is read as a repo reference (`"helm upgrade" requires 2 arguments`).
- The renderer re-renders the **Bridge chart** with those same values, so they must be the
  values the Bridge release was installed with.
- Re-run this on **every** Gateway upgrade. Nothing else re-applies the sidecar.

The Gateway must also be told to use the driver by socket, which
`examples/openshell-values.yaml` does:

```yaml
gatewayConfig:
  openshell.gateway:
    credential_drivers: [credential-bridge]
    default_credential_driver: credential-bridge
  openshell.credential_drivers.credential-bridge:
    transport: uds
    socket_path: /run/openshell/credential-bridge.sock
```

Naming the driver in `credential_drivers` is not enough — without the `transport = "uds"` /
`socket_path` table the Gateway refuses it as an unknown driver. `startup_timeout_secs` belongs
to the `command` transport and is rejected for `uds`.

### 3. Verify

```sh
kubectl -n openshell get pod <gateway-pod>            # 2/2, both containers Ready
kubectl -n openshell logs <gateway-pod> -c credential-bridge
kubectl -n openshell exec <gateway-pod> -c credential-bridge -- \
  /openshell-credential-bridge --probe-socket /run/openshell/credential-bridge.sock
```

Expected sidecar startup:

```
{"level":"INFO","msg":"credential driver ready","reader_backend":"vault","fail_fast":false}
{"level":"INFO","msg":"credential driver listening"}
```

The sidecar's own probes already run `--probe-socket`, so a `Ready` container means the driver
accepted the configuration, opened its store and bound the socket. In steady state the Gateway
polls it and you see `{"rpc":"GetCapabilities","code":"OK",…}`.

A full walkthrough of a real two-node install — including what was and was not verified there —
is [`docs/gateway-install-verification.md`](docs/gateway-install-verification.md).

### If the Gateway was applied with kubectl

A Gateway applied by hand has no Helm release, and the first `helm upgrade --install` that tries
to adopt it fails on every pre-existing object with `missing key "meta.helm.sh/release-name"`.
Annotate each object first — every kind the Gateway chart renders, including the `Role`,
`RoleBinding`, `NetworkPolicy` and `certgen` Jobs that are easy to forget — then `helm upgrade
--install` adopts them in place. Afterwards delete the Gateway pod once: Helm does not reconcile
a workload whose spec changed while the old pod still runs. The snippet is in
[`docs/gateway-install-verification.md`](docs/gateway-install-verification.md).

## Usage

### Resolve a Vault reference (`hcv:`)

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

Format: `hcv:<mount>/data/<logical-path>#<key>`. Multi-segment mounts are allowed
(`hcv:12345/global/app/kv/data/key#key`). The **store** step never reads Vault; the **resolve**
step does, and the value stays in memory. A reference to a path the workspace's Vault role
cannot read is refused at resolve time, not at store time — the reference is only a path.

Match the reference against the allowlist:

```yaml
vault:
  allowedPrefixes:
    - mount: secret
      prefix: "tenant-a/"     # trailing slash = whole directory
```

`prefix: ""` or `prefix: "*"` allows every path on that exact mount (Vault ACLs still apply);
a prefix without a trailing slash matches one exact logical path; partial globs are unsupported.
An empty list denies everything.

### Run without a database

```yaml
storage:
  backend: memory     # no PVC, no init job, nothing on disk
  allowManaged: true
  encryption:
    kekFile: /etc/credential-bridge/kek/kek
    kekId: my-key-v1
```

Handles and managed credentials disappear when the process restarts; recreate providers
afterwards. Use `postgres` when state must survive.

### Several workspaces, one gateway

Without `vault.auth.roles`, every workspace resolves under one Vault role, so any workspace can
read any path the allowlist reaches. The allowlist is a coarse pre-filter, not a boundary. Map
each workspace to its own role and let Vault enforce it:

```yaml
vault:
  allowedPrefixes:
    - mount: secret
      prefix: "*"          # the roles decide, not this list
  auth:
    role: openshell-unmapped   # fallback for unmapped workspaces; grant it no tenant paths
    roles:
      tenant-a: tenant-a-openshell
      tenant-b: tenant-b-openshell
```

Create the roles and policies in Vault first; each role binds the same ServiceAccount and
carries only its own policy. Each mapped role gets its own token, renewal and cache, so one
workspace never receives another's cached value. A complete values file is
[`examples/workspace-identities-values.yaml`](charts/openshell-credential-bridge/examples/workspace-identities-values.yaml).
The same per-workspace boundary can come from [onboarding the namespace through the tenant
API](#tenant-mappings-runtime-api) instead: that gives the workspace its own identity too.

One tenant can own several runtime namespaces (`t-x-1-rt1`, `t-x-1-rt2`, …) with secrets under
one tenant prefix. Set the ceiling at tenant granularity (`prefix: "t-itamid-os-1/"`); onboarding
a runtime through the API then **narrows** it further, as below.

### Tenant mappings (runtime API)

Onboard namespaces at runtime — no Helm change, no restart. Enable it with
`tenant.admin.existingSecret` (the listener stays off while that is empty, and the driver refuses
to start with an address and no token to read):

| Method | Path | Behavior |
| --- | --- | --- |
| `PUT` | `/api/v1/tenants` | Full replace of the tenant set. Validates, persists sealed to the store, activates immediately. |
| `DELETE` | `/api/v1/tenants/{namespace}` | Removes one tenant: config row, Vault identity, cached values. |
| `GET` | `/api/v1/tenants` | Configured tenants; tokens are redacted. |
| `GET` | `/api/v1/values` | Current in-memory values. |

Every route requires `Authorization: Bearer <token>`, read from `server.adminTokenFile`. No token
installed → 401 everywhere. Bind to a loopback or cluster-private address and reach it through
`kubectl port-forward` or a NetworkPolicy. An entry may also carry `"role"` to override the Vault
role; leave it out and each tenant authenticates under a role named after its own namespace.

```sh
kubectl -n openshell port-forward <gateway-pod> 9092:9092 -c credential-bridge
cat > tenants.json <<'JSON'
[
  {
    "namespace": "tenant-1",
    "sa": "vault-sa",
    "token": "<that namespace's projected SA JWT; optional>",
    "mapping": [
      {"key": "username", "path": "/v1/global/kv/data/tenant-1/secret/svc.admin.x", "rotation": "60s"},
      {"key": "mylxx",    "path": "/v1/global/kv/data/tenant-1/secret/abc123",      "rotation": "60s"}
    ]
  }
]
JSON
curl -X PUT http://127.0.0.1:9092/api/v1/tenants \
  -H "Authorization: Bearer $(cat admin-token)" --data-binary @tenants.json
curl -s http://127.0.0.1:9092/api/v1/values -H "Authorization: Bearer $(cat admin-token)"
```

`path` is a full KV v2 path and must include the `data/` route; `rotation` is a Go duration
string. Values are fetched per mapping, kept only in memory, and refreshed on each entry's
`rotation`; a failed read keeps the last good value. A mapping entry may also carry
`"inject"` for the vault-inject flow: with `vaultInject.enabled: true`, when the mapped value
changes the Bridge calls Gateway `UpdateProvider` with the entry's derived
`hcv:<mount>/data/<logical>#<key>` reference on each listed `{"provider": "...",
"credential": "..."}` target (workspace = the tenant namespace). It pushes once on first
observation (including after a Bridge restart), again on every change, and retries a failed
push on the next `rotation` tick. The Gateway re-stores the reference and resolves it fresh
(its cache entry for that reference is dropped before the push); use `stable_placeholder: true`
on the credential so running sandboxes keep the same placeholder. The tenant set is persisted in the
credential store (object type `bridge.tenant-mapping`, service-account tokens encrypted with
the KEK) and reloaded at startup — `memory` does not survive a restart. A
workspace becomes *constrained* once its namespace appears here: it may then resolve only the
tenant prefixes derived from its own mappings, even if the global allowlist and the Vault policy
would both have allowed it. `hcv:` references also start resolving under **that tenant's own**
Vault identity, so its policy — not `vault.auth.role` — is what authorizes the read; the lookup is
per call, so onboarding needs no restart and removing the tenant falls back to the default role.
`PUT` replaces the whole set, so a restart re-reads what the API last wrote.

A worked local test with observed output is [`docs/tenant-api-testing.md`](docs/tenant-api-testing.md).

### Bridge-managed `private_key_jwt`

Optional. With `privateKeyJWT.enabled: true` the Bridge discovers ProviderProfiles through the
Gateway API (client mTLS over `gateway.*`) and mints short-lived OAuth access tokens for
credentials that opt in. It is a reference-only flow: a raw access token is never sent to the
Gateway or written to credential storage. Minted tokens stay in an owner-bound in-memory
registry and reach the Gateway only as expiry plus a random, non-secret delivery-generation
nonce on the Provider record.

A credential is managed only when **both** hold:

- the profile's native `credentials[].refresh.strategy` is `external` (proto `EXTERNAL`), and
- the profile annotation `openshell.ai/credential-bridge/v1/credentials.<name>.kind` is
  `private_jwt_refresh`.

Ordinary static or `hcv:` credentials, unmarked `external` entries and Gateway-owned refresh
strategies (`oauth2_*`, `github_app_installation`, …) are left to the Gateway. Each managed
credential is an independent contract with its own client, private key, IdP, assertion and
cache. There is no deployment profile whitelist; `providerPollInterval` (default `60s`) is the
global Gateway `ListProviders` discovery interval.

Native profile fields carry the grant and are not copied into annotations: `name` (Bridge
identity and annotation namespace), `env_vars` (aliases share one grant; `env_vars[0]` is the
primary injection key), `refresh.token_url`, `refresh.scopes` and `refresh.refresh_before`.
`refresh.max_lifetime` is not the JWT assertion TTL. Bridge-only knobs live in profile
`annotations` under `openshell.ai/credential-bridge/v1/credentials.<name>.`: `kind`,
`private_key_ref`, `access_token_ref`, `client_id`, and optional `audience` (defaults to
`refresh.token_url`), `assertion_ttl` (default `120s`), `source` (`vault` or `files`),
`source_poll_interval`, `token_timeout`, and `insecure_skip_verify` (boolean, default `false` —
only that credential's OAuth token HTTP client skips TLS verification; Gateway mTLS and Vault
TLS are unchanged). Unknown annotations are ignored, and annotations never carry PEM, token or
bearer material. A complete example is
[`examples/privatejwt-profile.yaml`](charts/openshell-credential-bridge/examples/privatejwt-profile.yaml).

The private key is read through the configured reader: `vault` mode uses the workspace's
authorized Vault identity through `vault.allowedPrefixes` (which must cover the key path and
the stable `access_token_ref` binding); `files` mode needs an exact mapping for the private-key
input and reopens the file on every poll. For each exchange Bridge signs a fresh RS256 RFC 7523
assertion, exchanges it at the credential's token endpoint, installs the token in the in-memory
registry, then publishes expiry and a delivery-generation nonce with CAS `UpdateProvider`.
Missing Gateway receipts stay pending and retry with bounded backoff. On a memory miss or after
a restart the registry refreshes synchronously; when no binding is registered, normal `hcv:`
resolution remains the fallback.

```yaml
vault:
  allowedPrefixes:
    - {mount: secret, prefix: keys/}
    - {mount: secret, prefix: tokens/}   # stable output binding must be readable
gateway:
  target: https://openshell-gateway.example.com:443
  caFile: /run/secrets/gateway/ca.crt
  clientCertFile: /run/secrets/gateway/tls.crt
  clientKeyFile: /run/secrets/gateway/tls.key
  serverName: openshell-gateway
  timeout: 5s
privateKeyJWT:
  enabled: true
  gatewayCredentialDriver: credential-bridge
  gatewayCredentialRuntime: true
```

`gateway.*` is a client-mTLS connection to the Gateway control API; Bridge sends no bearer
token. Bridge does not require a certificate OU — the Gateway decides whether that identity may
call workspace APIs (operator auth still requires `OU=operator`). In Helm, set
`gatewayClient.existingSecret` and `gateway.fsGroup`; `gatewayClient.serverCA` selects a
separate server-trust Secret or ConfigMap when the chains differ. `storage.allowManaged` is
independent: legacy managed credentials may stay enabled while privatejwt tokens never enter
managed storage. This mode requires the external `credential-bridge` UDS driver and
`gatewayCredentialRuntime: true`; OpenShell v0.1.11 has no capability query to verify that, so
it is an explicit deployment prerequisite. No Vault write allowlist is needed; Vault KV history
is never modified.

### Diagnose Vault failures

Set `driver.logLevel: debug` (Helm) or `server.logLevel: debug` (Bridge YAML), or pass
`--log-level debug` for one run. Restart the Bridge after changing its configuration.

At `info`, logs show the startup CA source, availability changes, RPC summaries and failures;
`vault retry scheduled` names the failed operation (`auth`, `renew`, `health`), the HTTP status
when available, a fixed reason such as `tls_unknown_authority`, `tls_hostname_mismatch`,
`connection_refused`, `sealed` or `ha_connection_unhealthy`, and the retry delay. Debug adds
individual HTTP requests, successful operations, retry cooldowns and cache statistics.

No level prints Secret values, JWTs, Vault tokens, request or response bodies, headers, Secret
paths, or raw backend errors. CA files are read at startup and their contents are never logged.
An HTTP status of `299` in a debug health request is the Vault SDK's diagnostic override, not
proof of health.

## Configuration reference

[`deploy/config.yaml`](deploy/config.yaml) is the Bridge configuration reference; in Kubernetes
it is mounted at `/etc/openshell/credential-bridge.yaml`. **The parser rejects unknown fields.**

| Setting | What to configure |
| --- | --- |
| `reader.backend`, `reader.files` | `vault` (default) or `files`: exact one-field-per-file mappings below configured mount roots. File mode reopens each file on every resolve, disables the cache, and returns bytes unchanged — a trailing newline is significant. `reader.files.mountRoots` lists the absolute trust roots; `reader.files.mappings` is a list of `{mount, path, key, file}` with one file below a root per field. |
| `vault.address`, `vault.namespace` | Vault HTTPS URL and optional Enterprise namespace; required only in direct Vault mode. An API path prefix goes in the URL (`https://vault:8200/lob`); the client adds `/v1` itself. |
| `vault.allowedPrefixes` | Allowed `{mount, prefix}` pairs. `""`/`"*"` = every path on that exact mount; trailing `/` = a directory; otherwise one exact logical path. Prefixes omit the `data/` route. An empty list denies all references. |
| `vault.auth`, `vault.tls` | Kubernetes auth mount, role and projected JWT path; optional CA file, otherwise system roots. |
| `vault.auth.roles` | Maps a workspace to its own Vault role. A workspace absent from the map uses `vault.auth.role`. |
| `vault.writeAllowedPrefixes` | Legacy Vault write-path allowlist kept for compatibility; `private_key_jwt` no longer writes access tokens to Vault and does not need it. |
| `vault.timeout`, `vault.retry` | Per-request Vault timeout (default `5s`) and shared auth-retry backoff (`initialInterval` 1s, `maxInterval` 60s, `multiplier` 2, `jitter` 0.2). |
| `vault.failFast` | `false` by default: serve the socket without Vault and retry authentication in the background. `true`: require Vault authentication before exposing the socket. |
| `cache.ttl`, `cache.maxEntries` | Bounded in-memory cache of Vault reads. `ttl: 0s` disables it; expired entries are never served. |
| `storage.backend` | `sqlite` (default), `postgres`, or `memory`. Switching backends does **not** migrate existing records. |
| `storage.sqlite.path`, `storage.postgres.dsnFile` | SQLite PVC file, or a PostgreSQL DSN read from a Secret-mounted file (nonempty, ≤16 KiB, no surrounding whitespace). |
| `storage.allowManaged` | `false` by default. Set `true` to persist ordinary Gateway writes, including sandbox SSH host keys and OAuth refresh material. Independent of `private_key_jwt`, whose tokens stay in memory. |
| `storage.encryption.kekFile`, `kekId` | Read-only file with exactly 32 raw bytes (no newline, hex or base64) and its stable key ID. |
| `server.socketPath`, `server.metricsAddress` | Private Unix socket and optional HTTP `/metrics` listener. The examples bind metrics to `127.0.0.1:9091` to avoid the Gateway's port. |
| `server.adminAddress`, `server.adminTokenFile` | Optional tenant-mapping management API and its bearer token file. An empty address disables the API. |
| `server.logLevel` | `debug`, `info` (default), `warn`, `error`. |
| `gateway.target`, `gateway.caFile`, `gateway.clientCertFile`, `gateway.clientKeyFile`, `gateway.serverName`, `gateway.timeout` | Client-mTLS connection to the Gateway control API for `private_key_jwt` and `vaultInject`. `target` is an `https://` authority with no path, query, fragment or credentials; the cert/key/CA are absolute file paths; `timeout` is 100ms–30s (default `5s`). Bridge sends no bearer token; the Gateway decides whether the client identity is authorized. The Helm chart renders these from `gatewayClient.*`. |
| `privateKeyJWT.enabled`, `privateKeyJWT.providerPollInterval`, `privateKeyJWT.gatewayCredentialDriver`, `privateKeyJWT.gatewayCredentialRuntime` | Enable the discovered `private_key_jwt` controller. Discovery interval defaults to `60s` (1s–24h). When enabled, `gatewayCredentialDriver` must be `credential-bridge` and `gatewayCredentialRuntime` must be `true`. Contracts come from ProviderProfile annotations, not deployment configuration. |
| `vaultInject.enabled` | Push mapped Vault value changes into Gateway provider credentials through the Gateway control API (`gateway.*` client mTLS must be configured). Targets are the optional `inject` lists on tenant mapping entries; requires `reader.backend: vault`. One initial push per target happens at onboarding/startup, then only on change; a failed push retries on the next mapping `rotation`. |

The Vault role needs KV v2 `read` on the selected data paths plus normal token maintenance; it
needs no list, write or watch. Submit business credentials as references. With managed writes
enabled the Bridge cannot tell whether an ordinary string was originally read from Vault, so
protect the Pod, restrict `exec`/debug access, and back up the database and its KEK separately.
See [Design](docs/design.md) and [Security](SECURITY.md).

## The three credential flows

The Bridge serves three independent flows. They share the Vault client machinery, but not the
request path:

```
1. hcv: references  (sandbox credentials, pull model)
   openshell provider create --credential 'X=hcv:secret/data/...#k'
     -> Gateway ResolveCredentials RPC
          -> vault.allowedPrefixes check -> resolve under the workspace's role
               -> value returned to the sandbox (in-memory cache only)

2. Tenant mappings  (runtime configuration push, API model — plus optional vault inject)
   PUT /api/v1/tenants  (server.adminAddress)
     -> per-tenant Vault client (own role and optional token from the request body)
          -> NO allowedPrefixes check -> Vault role policies enforce isolation
               -> values held in memory, refreshed on each mapping's rotation
                    -> mapping.inject target + vaultInject.enabled: on change,
                       UpdateProvider(hcv: reference) over client mTLS so the
                       Gateway re-resolves and delivers the new value

3. private_key_jwt  (Gateway-managed external token minting, Bridge -> Gateway API)
   privateKeyJWT.enabled -> ListProviders over client mTLS (gateway.*)
     -> credential opted in by refresh.strategy=external + kind=private_jwt_refresh
          -> private key read as the workspace's Vault identity (or an exact file mapping)
               -> sign RS256 assertion, exchange at the IdP, hold the token in memory
                    -> CAS UpdateProvider with expiry and a non-secret delivery generation
```

- `vault.allowedPrefixes` guards flow 1 and the Vault-mode reads of flow 3 (private key and
  stable output binding). It is a coarse, process-wide pre-filter; it does not apply to
  tenant-mapping reads, whose isolation comes entirely from each tenant role's Vault policy.
- Flow 1 answers "what credential does this sandbox need?"; flow 2 answers "keep these
  per-tenant values fresh in the Bridge's memory."; flow 3 mints short-lived access tokens
  for Gateway-managed `external` credentials and publishes only their expiry and a non-secret
  generation nonce, never the token itself.
- Removing `allowedPrefixes` (or setting it to `*`) weakens flows 1 and 3 only; the tenant API
  keeps working unchanged, and vice versa.
- Flow 3 writes nothing to Vault or credentialed storage: `vault.writeAllowedPrefixes` is not
  needed and Vault KV history is not modified.
- A workspace becomes *constrained* once its namespace appears in `PUT /api/v1/tenants`: it may
  then resolve only references under the tenant prefixes derived from its own mappings (the first
  path segment of each mapped logical path, e.g.
  `t-itamid-os-1/secret/svc.admin.x` -> `t-itamid-os-1/`). A reference outside those prefixes is
  denied by the Bridge even if the global allowlist and the Vault policy would both have allowed
  it. Workspaces that are not onboarded keep the previous behavior and remain governed by the
  global allowlist alone. Vault role policies stay the second, independent layer.
## Local development

Install Go 1.26.11 (or a later 1.26 patch), GNU Make, and a C compiler for CGO SQLite. Helm is
needed for chart checks.

```sh
make build
bin/openshell-credential-bridge --version
make test
make test-integration
make chart-check
```

For a local run, edit a copy of `deploy/config.yaml` with your Vault settings, JWT and KEK paths
and a writable SQLite location (or `storage.backend: memory` to skip the database). Use a private
socket directory:

```sh
socket_dir="$(mktemp -d)"
bin/openshell-credential-bridge --config ./bridge-local.yaml --init-storage
bin/openshell-credential-bridge --config ./bridge-local.yaml \
  --bind-socket "$socket_dir/credential-bridge.sock"
# From another shell, with the same socket path:
bin/openshell-credential-bridge --probe-socket "$socket_dir/credential-bridge.sock"
```

The probe negotiates the protocol without resolving credentials or contacting Vault. Local
integration tests do not establish live Kubernetes/Gateway/Vault acceptance.

Other flags: `--config` (default `/etc/openshell/credential-bridge.yaml`), `--bind-socket`,
`--probe-socket`, `--init-storage`, `--log-level`, `--version`.

To regenerate the gRPC bindings, install `protoc`, `protoc-gen-go` and `protoc-gen-go-grpc`, then
run `make generate`. The vendored protocol and Go bindings target v0.1.11; provenance is in
[`proto/UPSTREAM`](proto/UPSTREAM).

## Raw Kubernetes deployment

Prefer the chart. If you need a hand-written Deployment, [`deploy/`](deploy/) has the pieces:
`config.yaml` (Bridge configuration), `sidecar-patch.yaml` (merged into the existing Gateway
Deployment), `gateway.toml` (merged into the Gateway configuration) and `init-storage-job.yaml`
(run once). Prepare the tenant PVC and the KEK Secret, set the image in both manifests, create the
ConfigMap, supply `vault-ca` with `ca.crt` or remove that mount, and keep Gateway autoscaling off.

```sh
kubectl -n openshell create configmap credential-bridge-config \
  --from-file=credential-bridge.yaml=deploy/config.yaml
```

The patch disables automatic token mounting and replaces only the Gateway's Kubernetes API token
mount; any custom container that depends on automatic mounting needs its own explicit projection.

## Images and releases

Images publish to `docker.io/laiks/openshell-credential-bridge` for `linux/amd64` and
`linux/arm64`. Every push to `main` publishes `:main` and an immutable `:sha-<commit>`; version
tags publish an immutable, signed version. Prefer a digest or `:sha-<commit>` over `:main`, which
moves. `VERSION` is the source version, not evidence of publication. See
[Releasing](docs/releasing.md) and the [Changelog](CHANGELOG.md).

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `expected exactly one Gateway workload named …` | `gateway.workloadName` does not match, or the workload is neither a Deployment nor a StatefulSet |
| `plugin: {Name: … Type:postrenderer/v1} not found` | Helm 4. `--post-renderer` only accepts a plugin there; use Helm 3 for this command, or apply the patch with `kubectl kustomize` yourself |
| `"helm upgrade" requires 2 arguments` | The values file was passed after the positional chart argument, or as a bare `--post-renderer-args -f` |
| `missing key "meta.helm.sh/release-name"` | The Gateway was applied with `kubectl` and has no release; annotate its objects first |
| `invalid credential encryption key` although the Secret holds 32 bytes | The Pod's `fsGroup` is not 65532, so the root-owned `0440` Secret volume is unreadable by the sidecar. Leave `gateway.fsGroup` unset |
| `invalid configuration document` | The rendered YAML was hand-edited or a value has the wrong type; the driver rejects unknown fields and coerced scalars |
| `credential storage unavailable` | Three causes in the order they bite: the image was built without CGO, the volume is not writable by the sidecar, or a 0-byte `credentials.db` was left by a failed `--init-storage` |
| `admin token file` at startup | The admin-token Secret's projected key name does not match `server.adminTokenFile` |
| Pod stuck in `ContainerCreating` with a missing-ConfigMap event | `vault.tls.existingConfigMap` names a ConfigMap that does not exist in the Gateway's namespace |
| Gateway never reads the socket | The Gateway's own `credential_drivers.credential-bridge` block still points at the old driver |
| `is not a built-in credential driver and has no [openshell.credential_drivers.…] table` | `credential_drivers` names the driver but the `transport = "uds"` / `socket_path` table is missing |
| `unknown field` in `[openshell.drivers.kubernetes]` | Legacy `server.drivers.kubernetes.*` spellings were set alongside the runtime keys |
| `unencrypted Vault connections are restricted to loopback` | `vault.address` is `http://` to a non-loopback host. Use HTTPS plus a CA, or port-forward to `127.0.0.1` |
| Sidecar `Init:ImagePullBackOff` although the image is on both nodes | kubelet GCs images no Pod references; re-import it or keep it in a registry the nodes can reach |

## Contribute

See [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md) and
[Code of Conduct](CODE_OF_CONDUCT.md). Licensed under
[Apache-2.0](LICENSE); see [NOTICE](NOTICE) for upstream attribution.
