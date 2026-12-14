# OpenShell Credential Bridge

[![CI](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

The OpenShell Credential Bridge is an external credential driver for [OpenShell v0.1.11](https://github.com/ai-openshell/openshell/tree/v0.1.11). The Gateway uses one driver, `credential-bridge`, over a Unix socket. Vault values are fetched on demand and kept only in a bounded in-memory cache — they never enter the database.

## Features

- **`hcv:` Vault references** — providers store an opaque handle, not a secret; the Bridge resolves KV v2 fields on demand, guarded by a per-mount/path allowlist.
- **Storage backends** — `sqlite` (default), `postgres` (DSN from a Secret-mounted file), or `memory` (no database at all; state is lost on restart).
- **Per-workspace Vault identities** — `vault.auth.roles` maps each workspace to its own Vault role, so Vault's policies enforce the boundary.
- **Multi-tenant secret mappings at runtime** — onboard namespaces through an HTTP management API; no Helm change, no restart. Values live in memory and refresh on a per-key rotation interval. See [Tenant mappings](#tenant-mappings-runtime-api).
- **Managed credentials** — with `storage.allowManaged: true`, Gateway-managed credentials (sandbox SSH host keys, OAuth refresh material) are stored encrypted with a KEK.
- **File backend** — read one-field-per-file credential files instead of talking to Vault.
- **Observability** — Prometheus `/metrics`, structured logs that never print secret values, tokens or paths.

## Quick samples

### Resolve a Vault reference (`hcv:` — sandbox credentials)

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

Reference format: `hcv:<mount>/data/<logical-path>#<key>` — the KV v2 data
path without `/v1/`, including `data/`, plus a top-level string field. Match
the path with the Bridge allowlist:

```yaml
vault:
  allowedPrefixes:
    - mount: "secret"
      prefix: "tenant-a/"     # trailing slash = whole directory
```

The store step never reads Vault; the resolve step does, and the value stays
in memory only. A reference to a path the tenant's Vault role cannot read is
refused at resolve time.

### Bridge-managed `private_key_jwt` profiles

The optional `privateKeyJWT` controller is a reference-only integration. It never
sends a raw access token to Gateway or `StoreCredential`, and it keeps minted
tokens, assertions, PEMs, and refresh state in process memory. Ordinary managed
credential storage remains an independent setting: `storage.allowManaged` may be
`true` for existing credential workflows without persisting privatejwt tokens.

Set `privateKeyJWT.enabled: true` to discover refresh contracts from custom
ProviderProfiles. Bridge does not take a deployment profile whitelist, and Helm
does not set `profileID`, `workspaces`, or `registrationID`. `Provider.type` is
the OpenShell profile ID. Profile administrators own native `refresh.token_url`
and the other non-secret parameters; Bridge trusts that configuration and does
not add an IdP host allowlist or extra scope restrictions. Private keys are read
through existing Vault prefixes or exact file mappings. Tokens and PEMs stay in
process memory.

At the default `info` log level, Bridge records controller startup, discovered
managed profiles and credentials, source reads/rotations, token exchange
start/success/failure, and Gateway generation publication acceptance or pending
retry. Successful exchanges include expiry, next-refresh time, trigger, and
latency; HTTP failures are classified as TLS, timeout, network, status, or
invalid response without logging status bodies. Gateway acceptance is not a
claim that Supervisor has already applied the environment. Memory-token cache
hits are `debug`; resolve failures are `warn` with workspace/provider/profile/
credential and a sanitized request ID. Logs never contain PEMs, tokens, JWTs,
Bearer values, complete `hcv:` locators, request forms, URLs with query/userinfo,
or upstream response bodies.

```yaml
vault:
  allowedPrefixes:
    - {mount: secret, prefix: keys/}
    - {mount: secret, prefix: tokens/} # stable output binding must be readable
gateway:
  target: https://127.0.0.1:8080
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

For the Helm chart, set `gatewayClient.existingSecret` to a dedicated Secret with
`tls.crt` and `tls.key`, and set `gateway.fsGroup` to the Bridge's nonroot-readable
group. In same-CA mode, the Secret must also provide `ca.crt`; the chart mounts it
read-only at `/run/secrets/gateway` without `subPath`. If the Gateway server uses a
different trust CA, configure `gatewayClient.serverCA.existingSecret` or
`existingConfigMap` instead; that separate source supplies `ca.crt`, so the client
Secret needs only the certificate and key. Bridge loads those files with the
standard TLS library and does not apply extra OU, CN, EKU, or file-mode admission
checks. You may set `gatewayClient.existingSecret: openshell-client-tls` to reuse
the ordinary Gateway client Secret. Whether that identity can call workspace APIs
is still decided by the live Gateway authentication configuration; an ordinary
user certificate is not guaranteed to be authorized. If Gateway operator
authentication is enabled, the Gateway server still requires `OU=operator`.

A credential is Bridge-managed only when both are true: native
`credentials[].refresh.strategy` is `external` (proto `EXTERNAL`), and the profile
annotation `openshell.ai/credential-bridge/v1/credentials.<name>.kind` is
`private_jwt_refresh`. There is no profile-wide `kind`. Ordinary static or `hcv:`
credentials, unmarked `external` entries, and Gateway-owned refresh strategies
(`oauth2_*`, `github_app_installation`, and similar) are left to Gateway. Each
managed credential has its own client, private key, IdP, and in-memory cache.

Use OpenShell v0.1.11 credential fields for the grant itself. Do not invent
`credentials[].annotations` or `credentials[].parameters`; those are not in the
profile schema. Native fields, not copied into annotations:

- `name` — Bridge identity and annotation namespace
- `env_vars` — aliases share one grant; `env_vars[0]` is the primary injection key
- `refresh.token_url`, `refresh.scopes`, `refresh.refresh_before`

Do not use `refresh.max_lifetime` as the JWT assertion TTL. Bridge-only knobs live
in profile `annotations` under prefix `openshell.ai/credential-bridge/v1/`:

| Annotation key | Role |
| --- | --- |
| `credentials.<name>.kind` | Must be `private_jwt_refresh` to opt in |
| `credentials.<name>.private_key_ref` | `hcv:` locator for the signing key |
| `credentials.<name>.access_token_ref` | Stable `hcv:` identity for the in-memory registry |
| `credentials.<name>.client_id` | OAuth client id |
| `credentials.<name>.audience` | Optional; defaults to `refresh.token_url` |
| `credentials.<name>.assertion_ttl` | Optional; default `120s` |
| `credentials.<name>.source` | Optional `vault` or `files` |
| `credentials.<name>.source_poll_interval` | Private-key reread cadence |
| `credentials.<name>.token_timeout` | Token HTTP timeout |
| `credentials.<name>.insecure_skip_verify` | Optional boolean; default `false`. When `true`, only this credential's OAuth token HTTP client skips TLS CA and hostname verification. Gateway mTLS and Vault TLS are unchanged. This is MITM-risky; prefer a trusted CA. |

Unknown annotations are ignored. Annotations must not contain PEMs, tokens, or
bearer values. See `charts/openshell-credential-bridge/examples/privatejwt-profile.yaml`.
Import with the standard custom-profile CLI (`openshell profile lint` / `import`;
import is create-only, and `openshell profile update` needs `resource_version`).

Helm `privateKeyJWT.providerPollInterval` (default `60s`) is the global Gateway
`ListProviders` discovery interval. `access_token_ref` is the stable hcv identity for
the in-memory registry; Bridge does not rewrite it. On a cache miss or after restart, the registry refreshes the token
synchronously; if no binding is registered, normal hcv resolution remains the
fallback. Each changed token is held transiently, installed in the owner-bound
in-memory registry, and published through CAS `UpdateProvider` using only expiry
and a random, non-secret controller-owned delivery-generation nonce. Source-change
fingerprints stay internal and are never logged, metered, sent to Gateway, or
persisted. Missing delivery receipts remain pending and retry with bounded
exponential backoff and jitter.

OpenShell v0.1.11 does not expose a runtime-capability query. The external
`credential-bridge` UDS driver and Gateway CredentialRuntime must therefore be
enabled as an explicit deployment prerequisite; Bridge does not claim to detect
it automatically. No Vault write allowlist is required for privatejwt, and Vault
KV history is not modified by the controller.

### Run without a database
```yaml
storage:
  backend: memory     # no PVC, no init job, nothing on disk
  allowManaged: true
  encryption:
    kekFile: /etc/credential-bridge/kek/kek
    kekId: my-key-v1
```

Handles and managed credentials disappear when the process restarts; recreate
providers after a restart. Use `postgres` when state must survive.

### Onboard tenants through the API (configuration push)

With `server.adminAddress: "${ADMIN_BIND:-127.0.0.1:9092}"` enabled:

```sh
export ADMIN_URL=http://127.0.0.1:9092
export TENANT_NS=tenant-1          # your tenant namespace; the Vault role defaults to it
curl -X PUT "$ADMIN_URL/api/v1/tenants" --data-binary @tenants.json
curl -s "$ADMIN_URL/api/v1/values"
```

```json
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
```

Details in [Tenant mappings](#tenant-mappings-runtime-api).

### The two credential paths, and how they relate

The Bridge serves two independent credential flows; they share the Vault client
machinery but not the request path:

```
1. hcv: references (sandbox credentials, pull model)
   openshell provider create --credential 'X=hcv:secret/data/...#k'
     └─ Gateway ResolveCredentials RPC
          └─ vault.allowedPrefixes check  →  resolve under the workspace's role
               └─ value returned to the sandbox (in-memory cache only)

2. Tenant mappings (runtime configuration push, API model)
   PUT /api/v1/tenants  (server.adminAddress)
     └─ per-tenant Vault client (own role/token from the request body)
          └─ NO allowedPrefixes check  →  Vault role policies enforce isolation
               └─ values held in memory, refreshed every mapping's rotation
```

- `vault.allowedPrefixes` guards **only** path 1. It is a coarse, process-wide
  pre-filter on Gateway resolve requests; it does not apply to tenant-mapping
  reads, whose isolation comes entirely from each tenant role's Vault policy.
- Path 1 answers "what credential does this sandbox need?"; path 2 answers
  "keep these per-tenant values fresh in the Bridge's memory."
- Removing `allowedPrefixes` (or setting it to `*`) weakens path 1 only; the
  tenant API keeps working unchanged, and vice versa.

#### Tenant prefixes: one tenant, many runtimes

A tenant such as `t-itamid-os-1` owns several runtime namespaces
(`t-itamid-os-1-rt1`, `t-itamid-os-1-rt2`, …), and its secrets live under one
tenant prefix. Configure the process-wide ceiling at tenant granularity:

```yaml
vault:
  allowedPrefixes:
    - mount: secret
      prefix: "t-itamid-os-1/"   # tenant root, trailing slash = whole subtree
```

On top of that ceiling, onboarding a runtime through the API **narrows** it:
a workspace becomes *constrained* once its namespace appears in
`PUT /api/v1/tenants`, and may then resolve only references under the tenant
prefixes derived from its own mappings (the first path segment of each mapped
logical path, e.g. `t-itamid-os-1/secret/svc.admin.x` → `t-itamid-os-1/`).
A reference outside those prefixes is denied by the Bridge even if the global
allowlist and the Vault policy would both have allowed it. Workspaces that are
not onboarded keep the previous behavior and remain governed by the global
allowlist alone. Vault role policies stay the second, independent layer.

## Deploy

Follow the [Helm chart guide](charts/openshell-credential-bridge/README.md) for prerequisites and commands. Use one active Gateway replica, a stable 32-byte raw KEK in an existing Secret, and one storage backend: the default tenant SQLite PVC, an external PostgreSQL database whose DSN is mounted from a Secret file, or `memory` for ephemeral deployments (no PVC, no init job). Direct Vault mode also needs a role bound to the Gateway Pod's namespace, ServiceAccount and Vault token audience; file mode instead mounts only configured credential files. The Bridge is a native sidecar. Its startup probe negotiates over `/run/openshell/credential-bridge.sock` before the Gateway starts. Storage credentials, credential files, Vault token and KEK are not mounted in the Gateway or sandboxes.

Initialize a **new** SQLite or PostgreSQL database explicitly using the chart's optional Job, or run [`deploy/init-storage-job.yaml`](deploy/init-storage-job.yaml) once when using the raw deployment. The Job runs `--init-storage` without contacting Vault. The `memory` backend needs no bootstrap. Disable or delete the Job when bootstrap succeeds, before starting the Gateway. Normal startup will not create a missing database and refuses the wrong KEK. If the database or KEK is lost, restore the matching backups; do not initialize a replacement for a running tenant. This is a new storage owner, not an in-place migration: do not point a Gateway with existing handles at it.

For a raw Deployment, prepare the tenant PVC and KEK Secret, set the published Bridge image in both manifests, and create the configuration ConfigMap in the Gateway namespace from the edited [`deploy/config.yaml`](deploy/config.yaml):

```sh
kubectl -n openshell create configmap credential-bridge-config \
  --from-file=credential-bridge.yaml=deploy/config.yaml
```

Supply `vault-ca` with `ca.crt`, or remove its mount and `vault.tls` from the sample to use system roots. Run and remove the bootstrap Job, merge [`deploy/gateway.toml`](deploy/gateway.toml) into the Gateway configuration, and merge [`deploy/sidecar-patch.yaml`](deploy/sidecar-patch.yaml) into the existing Deployment. Preserve the Gateway's existing requirements, including RBAC, TLS and its own database. The patch disables automatic token mounting and replaces only the Gateway's Kubernetes API token mount, so any custom containers that depend on automatic mounting need their own explicit projection. Keep Gateway autoscaling off.

Images are published to `docker.io/laiks/openshell-credential-bridge` for `linux/amd64` and `linux/arm64`.

Every push to `main` publishes `:main` and an immutable `:sha-<commit>` tag. Version
tags publish an immutable version and are signed. Prefer a digest or `:sha-<commit>`
over `:main`, which moves. `VERSION` is not evidence of publication. See
[Releasing](docs/releasing.md).

## Configure

Use [`deploy/config.yaml`](deploy/config.yaml) as the Bridge configuration reference. In Kubernetes it is mounted at `/etc/openshell/credential-bridge.yaml`. The YAML parser rejects unknown fields.

| Setting | What to configure |
| --- | --- |
| `reader.backend`, `reader.files` | `vault` (default) or exact one-field-per-file mappings below configured mount roots. File mode reopens each file on every resolve. |
| `vault.address`, `vault.namespace` | Vault HTTPS URL and optional namespace; required only for direct Vault mode. An enterprise API path prefix goes in the URL (`https://vault:8200/lob`); the client adds `/v1` itself, so do not include it. |
| `vault.allowedPrefixes` | Allowed mount and logical path pairs for hcv reads. Match the Vault role's read ACL. |
| `vault.writeAllowedPrefixes` | Legacy KV2 write paths retained for compatibility; private_key_jwt no longer writes access tokens to Vault. |
| `vault.auth`, `vault.tls` | Kubernetes auth mount, role and projected JWT path; optional CA file, otherwise system roots. |
| `vault.auth.roles` | Maps a workspace to its own Vault role, so Vault enforces per-workspace authorization. A workspace absent from the map uses `vault.auth.role`. See [Several workspaces](#several-workspaces-one-sidecar-gateway). |
| `vault.failFast` | `false` by default: serve the store without Vault and retry authentication in the background. `true`: require Vault authentication before exposing the socket. |
| `cache.ttl`, `cache.maxEntries` | Bounded in-memory cache of Vault reads. `ttl: 0s` disables it; expired entries are never used. |
| `storage.backend` | `sqlite` (default), `postgres`, or `memory`. |
| `storage.sqlite.path`, `storage.postgres.dsnFile` | SQLite PVC file, or a PostgreSQL DSN read from a Secret-mounted file. Switching backends does not migrate existing records. |
| `storage.allowManaged` | Defaults to `false`. This setting is independent of private_key_jwt; `true` permits ordinary Gateway writes to be persisted encrypted, while privatejwt tokens remain in memory. |
| `storage.encryption.kekFile`, `kekId` | Read-only file containing exactly 32 raw bytes (no newline, hex, or base64 text) and its stable key ID. |
| `server.socketPath`, `server.metricsAddress` | Private Unix socket and optional HTTP `/metrics` listener. The deployment examples bind metrics to `127.0.0.1:9091` to avoid the Gateway's port. |
| `server.adminAddress` | Optional HTTP listener for the tenant-mapping management API (see [Tenant mappings](#tenant-mappings-runtime-api)). Empty disables it. |
| `server.logLevel` | `debug`, `info` (default), `warn`, or `error`. Override for one run with `--log-level debug`. Helm uses `driver.logLevel`. |
| `gateway.*` | Local Gateway sidecar control-plane connection rendered by the raw config. Helm users configure `gatewayClient.existingSecret` and `gateway.fsGroup`; the chart mounts client TLS only into Bridge. Bridge presents the selected client certificate over mTLS and never sends a bearer token, server private key, or CA signing key. Gateway, not Bridge, decides whether that identity is authorized. |
| `privateKeyJWT.*` | Optional discovered refresh controller. `enabled` starts all-workspace discovery; contracts come from custom ProviderProfile credentials (`refresh.strategy: external` plus per-credential `credentials.<name>.*` annotations) rather than a deployment whitelist. Requires the external credential-bridge UDS driver and Gateway CredentialRuntime. `storage.allowManaged` remains independent. |

The Vault role needs KV v2 `read` on every selected input and stable output binding listed by `vault.allowedPrefixes`. Privatejwt does not write output fields or require a Vault write allowlist. In `files` mode, map the private-key input; an output mapping is optional fallback configuration, not a Bridge write target. It needs no list or watch privileges. Protect the Pod, restrict exec/debug access, and protect and back up the database and its KEK separately. See [Design](docs/design.md) and [Security](SECURITY.md).

### Several workspaces, one sidecar Gateway

The sidecar Bridge uses one client-mTLS connection and discovers all workspaces
through paginated `ListProviders`. Provider updates remain named-workspace CAS
operations. Without `vault.auth.roles` every workspace
resolves under one Vault role, so any workspace can read any path
`vault.allowedPrefixes` reaches. The allowlist is process-wide: it is a coarse
pre-filter, not a tenant boundary.

Map each workspace to its own Vault role and let Vault enforce the boundary with
that role's own policy:

```yaml
vault:
  allowedPrefixes:
    - mount: secret
      prefix: "*"          # the roles decide, not this list
  auth:
    role: openshell-unmapped   # fallback; grant it no tenant paths
    roles:
      tenant-a: tenant-a-openshell
      tenant-b: tenant-b-openshell
```

Each mapped role gets its own Vault token, renewal and retry state, and its own
read cache, so one workspace never receives another's cached value. A resolve
batch spanning workspaces reads under each workspace's own identity. Workspaces
sharing a role share one session but still keep separate caches.

Create the roles and policies in Vault first. Every role binds the same service
account; Vault tells them apart by role, and each role carries only its own
policy. [`charts/openshell-credential-bridge/examples/workspace-identities-values.yaml`](charts/openshell-credential-bridge/examples/workspace-identities-values.yaml)
is a complete values file.

A workspace that stores a reference to another tenant's path is refused by Vault
at resolve time, not at store time: the reference is only a path, and Vault
decides who may read it.

### Tenant mappings (runtime API)

Onboard several Kubernetes namespaces at runtime — the same service-account name
in each namespace, mapped to its own Vault role — without editing the Bridge
configuration or restarting through Helm. Set `server.adminAddress` (for example
`"0.0.0.0:9092"`; empty disables the API) and the Bridge serves a small
management HTTP API:

| Method | Path | Behavior |
| --- | --- | --- |
| `PUT` | `/api/v1/tenants` | Full replace of the tenant set. Validates, persists to the credential store, and activates immediately. |
| `DELETE` | `/api/v1/tenants/{namespace}` | Removes one tenant: config row, Vault identity and cached values. |
| `GET` | `/api/v1/tenants` | Configured tenants; tokens are redacted. |
| `GET` | `/api/v1/values` | Current in-memory values. |

Sample body:

```json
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
```

```sh
curl -X PUT http://127.0.0.1:9092/api/v1/tenants --data-binary @tenants.json
curl -s http://127.0.0.1:9092/api/v1/values
```

Each tenant authenticates as its own Kubernetes identity (`role` defaults to the
namespace; `token` is optional and, when set, may be another namespace's SA JWT)
and gets its own Vault client, so Vault's per-role policies enforce the boundary.
Values are fetched per mapping and kept only in memory, refreshed on each entry's
`rotation` interval; a failed read keeps the last good value. The tenant
configuration itself is persisted in the credential store (object type
`bridge.tenant-mapping`, any `storage.backend`; PostgreSQL survives restarts,
`memory` does not) and reloaded at startup. `path` is a full KV v2 path and must
include the `data/` route; `rotation` is a Go duration string.

Service-account tokens travel only through this API and are encrypted at rest
with the configured KEK; the YAML document keeps rejecting `auth.token`. The
API has no authentication of its own — bind it to a loopback or
cluster-private address and reach it through port-forward or a network policy.

A worked local test — setup, commands and observed output with placeholders —
is in [`docs/tenant-api-testing.md`](docs/tenant-api-testing.md).

### Diagnose Vault failures

Set `driver.logLevel: debug` in Helm values, `server.logLevel: debug` in the
Bridge YAML, or run `openshell-credential-bridge --config bridge.yaml --log-level debug`.
Restart the Bridge after changing its configuration.

At the default `info` level, logs show startup CA source/file, availability
changes, RPC summaries and failures. `vault retry scheduled` includes the failed
operation (`auth`, `renew`, or `health`), HTTP status when available, a fixed
reason such as `tls_unknown_authority`, `connection_refused`, `sealed` or
`ha_connection_unhealthy`, and the retry delay. Failed Vault reads include their
reason and status as well. Debug additionally shows individual HTTP requests,
successful operations, retry cooldowns and cache statistics; Prometheus metrics
remain available separately and are not dumped into logs.

No level prints Secret values, JWTs, Vault tokens, request/response bodies,
headers, Secret paths or raw backend error messages. HTTP status `299` in a
debug health request is the Vault SDK's diagnostic status override, not proof
of health: use the subsequent health result/retry reason. CA files are read
at startup; their contents are never logged.

## Develop

Install Go 1.26.11 or a later 1.26 patch, GNU Make, and a C compiler for CGO SQLite. Helm is needed for chart checks.

```sh
make build
bin/openshell-credential-bridge --version
make test
make test-integration
make chart-check
```

For a local run, edit a copy of `deploy/config.yaml` with the Vault settings, JWT and KEK file paths, and a writable SQLite location (or `storage.backend: memory` to skip the database). Use a private socket directory:

```sh
socket_dir="$(mktemp -d)"
bin/openshell-credential-bridge --config ./bridge-local.yaml --init-storage
bin/openshell-credential-bridge --config ./bridge-local.yaml \
  --bind-socket "$socket_dir/credential-bridge.sock"
# From another shell (use the same socket path):
# bin/openshell-credential-bridge --probe-socket "$socket_dir/credential-bridge.sock"
```

The probe negotiates the protocol without resolving credentials or contacting Vault. Local integration tests do not establish live Kubernetes/Gateway/Vault acceptance. The vendored protocol and Go bindings target v0.1.11; provenance is recorded in [`proto/UPSTREAM`](proto/UPSTREAM). To regenerate the bindings, install `protoc`, `protoc-gen-go`, and `protoc-gen-go-grpc`, then run `make generate`.

See [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md), and [Code of Conduct](CODE_OF_CONDUCT.md). The project is licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE) for upstream attribution.