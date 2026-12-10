# OpenShell Credential Bridge

[![CI](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/AIAgentRuntime/openshell-credential-bridge/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

The OpenShell Credential Bridge is an external credential driver for [OpenShell v0.1.11](https://github.com/ai-openshell/openshell/tree/v0.1.11). It resolves existing credentials by unchanged `hcv:` references from Vault KV v2 or explicitly mapped read-only files, and stores OpenShell-managed credentials encrypted in SQLite (default) or PostgreSQL. The Gateway uses one driver, `credential-bridge`, over a Unix socket.

## Use a Vault reference

```sh
openshell provider create --name ado-user1 --type azure-devops \
  --credential 'ADO_ACCESS_TOKEN=hcv:secret/data/tenant-a/ado/user1#pat'
```

The imported provider profile must declare `ADO_ACCESS_TOKEN`. Use `hcv:<mount>/data/<logical-path>#<key>`: copy the Vault KV v2 data path without `/v1/`, then append `#` and the name of a top-level string field. Include `data/` in the reference, not in the allowlist's logical `prefix`. Missing `data/`, `metadata/` routes, and disallowed paths are rejected rather than stored as regular credentials.

Mounts may have multiple segments. For `/v1/12345/global/app/kv/data/key`,
the mount is `12345/global/app/kv`, the logical path is `key`, and the
reference is `hcv:12345/global/app/kv/data/key#key`. The first `/data/`
separates the mount from the logical path; do not prepend `/` to the reference
path. Configure the corresponding allowlist in the Bridge (or Helm values):

```yaml
vault:
  allowedPrefixes:
    - mount: "12345/global/app/kv"
      prefix: "key"
```

Without a trailing slash, `prefix: "key"` allows only the exact logical path
`key`, not `key2` or `key/child`. With a trailing slash, `prefix: "team/"`
allows descendants under `team/`. Use `prefix: ""` or `prefix: "*"` to allow
every logical path on that exact mount; Vault ACLs still apply. Partial globs
such as `team/*` are not supported. Quote these YAML values: an unquoted `*`
is an alias and a bare `prefix:` is null, not an empty string.
An empty `allowedPrefixes: []` denies all references.
Prefixes do not include the KV v2 `data/` route or the field selector after `#`.
A Vault Enterprise namespace belongs in `vault.namespace`, not in the mount
or reference.

The Bridge stores the reference metadata and returns an opaque handle without reading Vault. Resolve reads Vault on demand or uses an unexpired in-memory entry; values fetched from Vault never enter SQLite. Deleting a reference does not delete the Vault secret. The Bridge does not push changes into running sandboxes.

## Multi-tenant secret mappings (runtime API)

Onboard several Kubernetes namespaces at runtime — the same service-account name
in each namespace, mapped to its own Vault role — without editing the Bridge
configuration or restarting through Helm. Set `server.adminAddress` (for example
`"0.0.0.0:9092"`; empty disables the API) and the Bridge serves a small
management HTTP API:

| Method | Path | Behavior |
| --- | --- | --- |
| `PUT` | `/api/v1/tenants` | Full replace of the tenant set. Validates, persists to the credential store, and activates immediately. |
| `GET` | `/api/v1/tenants` | Configured tenants; tokens are redacted. |
| `GET` | `/api/v1/values` | Current in-memory values. |

Sample body:

```json
[
  {
    "namespace": "t-50933-rt-1",
    "sa": "vault-sa",
    "token": "<that namespace's projected SA JWT; optional>",
    "mapping": [
      {"key": "username", "path": "/v1/global/kv/data/t-50933-rt-1/secret/svc.admin.x", "rotation": "60s"},
      {"key": "mylxx",    "path": "/v1/global/kv/data/t-50933-rt-1/secret/abc123",      "rotation": "60s"}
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

Service-account tokens travel only through this API: `auth.token` stays
rejected in the YAML document. The API has no authentication of its own — bind
it to a loopback or cluster-private address and reach it through port-forward or
a network policy.

## Deploy

Follow the [Helm chart guide](charts/openshell-credential-bridge/README.md) for prerequisites and commands. Use one active Gateway replica, a stable 32-byte raw KEK in an existing Secret, and either the default tenant SQLite PVC or an external PostgreSQL database whose DSN is mounted from a Secret file. Direct Vault mode also needs a role bound to the Gateway Pod's namespace, ServiceAccount and Vault token audience; file mode instead mounts only configured credential files. The Bridge is a native sidecar. Its startup probe negotiates over `/run/openshell/credential-bridge.sock` before the Gateway starts. Storage credentials, credential files, Vault token and KEK are not mounted in the Gateway or sandboxes.

Initialize a **new** database explicitly using the chart's optional Job, or run [`deploy/init-storage-job.yaml`](deploy/init-storage-job.yaml) once when using the raw deployment. The Job runs `--init-storage` without contacting Vault. Disable or delete the Job when bootstrap succeeds, before starting the Gateway. Normal startup will not create a missing database and refuses the wrong KEK. If the database or KEK is lost, restore the matching backups; do not initialize a replacement for a running tenant. This is a new storage owner, not an in-place migration: do not point a Gateway with existing handles at it.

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
| `vault.allowedPrefixes` | Allowed mount and logical path pairs, for example `{mount: secret, prefix: tenant-a/}` for a directory, or `{mount: "12345/global/app/kv", prefix: key}` for one exact path. Match the Vault role's read ACL. |
| `vault.auth`, `vault.tls` | Kubernetes auth mount, role and projected JWT path; optional CA file, otherwise system roots. |
| `vault.auth.roles` | Maps a workspace to its own Vault role, so Vault enforces per-workspace authorization. A workspace absent from the map uses `vault.auth.role`. See [Several workspaces](#several-workspaces-one-gateway). |
| `vault.failFast` | `false` by default: serve SQLite without Vault and retry authentication in the background. `true`: require Vault authentication before exposing the socket. |
| `cache.ttl`, `cache.maxEntries` | Bounded in-memory cache of Vault reads. `ttl: 0s` disables it; expired entries are never used. |
| `storage.backend`, `storage.sqlite.path`, `storage.postgres.dsnFile` | `sqlite` (default) with a PVC file, or `postgres` with a DSN read from a Secret-mounted file. Switching does not migrate existing records. |
| `storage.allowManaged` | Defaults to `false`. Explicitly set it to `true` to support ordinary Gateway writes, including sandbox SSH and refresh material. |
| `storage.encryption.kekFile`, `kekId` | Read-only file containing exactly 32 raw bytes (no newline, hex, or base64 text) and its stable key ID. |
| `server.socketPath`, `server.metricsAddress` | Private Unix socket and optional HTTP `/metrics` listener. The deployment examples bind metrics to `127.0.0.1:9091` to avoid the Gateway's port. |
| `server.adminAddress` | Optional HTTP listener for the tenant-mapping management API (see [Multi-tenant secret mappings](#multi-tenant-secret-mappings-runtime-api)). Empty disables it. |
| `server.logLevel` | `debug`, `info` (default), `warn`, or `error`. Override for one run with `--log-level debug`. Helm uses `driver.logLevel`. |

The Vault role needs KV v2 `read` on the selected data paths and the normal token maintenance permissions; it needs no KV list, write, or watch privileges. Submit business credentials as references. With managed writes enabled, the Bridge cannot tell whether an ordinary string was originally read from Vault. Protect the Pod, restrict exec/debug access, and protect and back up the database and its KEK separately. See [Design](docs/design.md) and [Security](SECURITY.md).

### Several workspaces, one gateway

One gateway serves many workspaces. Without `vault.auth.roles` every workspace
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

For a local run, edit a copy of `deploy/config.yaml` with the Vault settings, JWT and KEK file paths, and a writable SQLite location. Use a private socket directory:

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
