# OpenShell Credential Bridge chart

This chart installs the Bridge configuration and, when enabled, a one-time ObjectStore
initialization Job. Its post-renderer injects a native sidecar into the unmodified OpenShell
v0.1.11 Gateway chart.

The end-to-end install walkthrough — prerequisites, the two `helm` commands, verification, and
every failure mode seen on a real cluster — is in the
[project README](../../README.en.md) ([中文](../../README.zh-CN.md)). This page is the chart's
own reference: what it renders, and what every value does.

## What it renders

| Invocation | Objects |
| --- | --- |
| `helm install <release> <chart>` | ConfigMap (the driver YAML), PVC (SQLite mode), optional CA ConfigMap, optional `init-storage` Job |
| `helm template … --set render.gatewayPatch=true` | Nothing applied. A strategic-merge patch for the Gateway workload, consumed by `post-renderer/inject-sidecar.sh` |

The patch is what puts the driver inside the Gateway Pod: a `credential-bridge` native sidecar
(an init container with `restartPolicy: Always`), a `credential-bridge-socket-setup` init
container, a memory-backed `emptyDir` for the Unix socket, and the projected service-account
token Vault authenticates with. The Gateway container gets the same socket mounted, plus its own
projected Kubernetes token so it keeps API access after `automountServiceAccountToken: false`.
A non-root init container prepares the private socket directory, and the Bridge's `--probe-socket`
startup probe blocks Gateway startup until negotiation succeeds.

The sidecar runs as uid and gid `65532`. Kubernetes makes a Secret or ConfigMap volume readable
by the Pod's group only when the Pod spec sets `fsGroup`, so the chart defaults the patched
Gateway Pod to `fsGroup: 65532` and the bootstrap Job to the same value: the Gateway container
joins the Bridge's group rather than the other way round. Leave `gateway.fsGroup` unset unless
you need the whole Pod in another group, and change `bridge.securityContext` with it.
`make chart-check` fails if the rendered patch loses that `fsGroup`.

The Vault-audience JWT, the KEK, the admin token and (in SQLite mode) the storage PVC are mounted
only in the Bridge. With `privateKeyJWT.enabled` or `vaultInject.enabled`, the patch also mounts
the Gateway client-mTLS Secret read-only into the Bridge (mode `0440`) and renders the `gateway`
block (plus `privateKeyJWT` and/or `vaultInject` when enabled); `gateway.fsGroup` must be set so
the nonroot Bridge can read it. The patch disables
automatic token mounting and explicitly restores the
Gateway's Kubernetes API token, CA and namespace files at their normal location; it does not
change the Gateway peer token, TLS, RBAC, or its own persistent volumes. If a custom Gateway Pod
includes additional containers relying on a default token mount, supply their own explicit mounts.
Do not mount the socket in a sandbox.

## Prerequisites

- Kubernetes 1.29 or later with native sidecars enabled, **Helm 3**, and `kubectl` for the
  post-renderer's local Kustomize step.
- One active Gateway replica and no autoscaling. Its name, kind and container name must match
  `gateway.workloadName` and `gateway.containerName`.
- A storage backend, chosen once: SQLite (the default) needs a tenant-specific filesystem PVC
  with SQLite-compatible locking, either existing (`storage.existingClaim`) or created from
  `storage.persistence`. Keep it separate from the Gateway database and prefer
  `ReadWriteOncePod`. PostgreSQL mode instead needs a reachable database and a read-only Secret
  item containing its DSN; it does not create or mount the SQLite PVC. `memory` needs nothing.
- An existing Secret with `kek` containing **exactly 32 raw random bytes**. Provision it from a
  protected binary file using `--from-file=kek=/secure/path/kek` or your secret-management system.
  The mounted bytes, not Kubernetes' YAML representation, must be raw. Do not use
  `--from-literal`, hex, base64 text, a trailing newline, or Helm values for key material.
- When `privateKeyJWT.enabled` or `vaultInject.enabled` is true, a client-mTLS TLS Secret in `gatewayClient.existingSecret`
  (default keys `tls.crt` and `tls.key`; in same-CA mode also `ca.crt`) that the Gateway accepts as
  an operator identity. Bridge loads it with the standard TLS library without extra OU, CN, EKU or
  file-mode checks; the live Gateway still decides whether that identity can call workspace APIs
  (operator auth may require `OU=operator`). Use `gatewayClient.serverCA` for a separate Gateway
  server trust CA. `gateway.fsGroup` is required so the nonroot Bridge can read the `0440` mount.
- For the default `reader.backend: vault`, a Vault Kubernetes auth role bound to the Gateway Pod's
  exact namespace and ServiceAccount, and the Vault audience (`vault` in the example). Grant only
  KV v2 data-path `read` under the allowed prefix, plus normal token-maintenance permissions.
  Supply a Vault CA ConfigMap for a private CA, or omit it to use system trust.
- For `reader.backend: files`, a CSI or renderer volume whose exact files are listed in
  `reader.files.mappings`. File mode does not create a Vault client and does not require
  `vault.address` or `vault.auth`; `vault.allowedPrefixes` remains the authorization policy for
  the unchanged `hcv:` references. When `privateKeyJWT` is enabled, mappings must cover each
  private-key input; the `access_token_ref` binding is a stable driver-owned `hcv:` reference and
  is not rewritten by Bridge. See `examples/privatejwt-files-values.yaml`.

## Bootstrap and install

In the Gateway namespace, start with `examples/bridge-values.yaml` for SQLite or
`examples/postgres-values.yaml` for PostgreSQL, edit it for your tenant, and save it as
`bridge-values.yaml`. Use an available Bridge image and set `storage.allowManaged: true` to
support Gateway-generated credentials. For a new empty database or schema, enable and wait for
the bootstrap Job **before** starting the Gateway:

```sh
chart=charts/openshell-credential-bridge
helm upgrade --install bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=true --wait --wait-for-jobs
# Remove the completed Job and keep bootstrap disabled for ordinary operation.
helm upgrade bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=false
```

Do not leave bootstrap enabled for ordinary operation. The Job mounts configuration, KEK, and
either the SQLite PVC or the PostgreSQL DSN Secret; it has no socket or ServiceAccount token and
does not contact Vault. PostgreSQL initialization is concurrency-safe, but normal runtime still
performs no DDL. If startup refuses a missing or unsupported schema or a wrong KEK, recover the
matching database and KEK instead of trying to repair it at runtime.

Install OpenShell with your normal Gateway values and this example overlay. The post-renderer must
receive the same Bridge release name, chart and values:

```sh
helm upgrade --install openshell oci://quay.io/ai-openshell/charts/openshell \
  --version 0.1.11 -n openshell \
  -f "$chart/examples/openshell-values.yaml" \
  --post-renderer "$chart/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$chart" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml
```

`--post-renderer` takes an executable path on Helm 3 only; Helm 4 resolves it exclusively as a
plugin and rejects the script with `plugin: {Name: … Type:postrenderer/v1} not found`. Either run
Helm 3, or apply the patch with `kubectl kustomize` yourself. Always re-run it on every Gateway
upgrade: nothing else re-applies the sidecar.

The v0.1.11 source chart is also available at `deploy/helm/openshell` in the upstream checkout;
use the matching Gateway image version if rendering that source chart directly. The patch targets
`gateway.workloadName` and `gateway.containerName`, and refuses to proceed unless exactly one
Gateway workload matched. The example selects `credential-bridge` as the sole credential owner
and disables autoscaling. The patch sets one replica and uses `Recreate` for a Deployment to avoid
overlapping writers. Use a fresh credential store, not a Gateway with previously issued handles.

ConfigMap changes from the Bridge chart trigger a rollout when the Gateway is rendered again;
restart deliberately after changing an external CA ConfigMap.

## Mounted credential files

The CSI and Vault Agent values examples require a Bridge image that contains this mounted-file
Reader; the chart default `appVersion` does include it, but pin an image you have tested if your
cluster is offline. private_key_jwt also supports files mode for its private-key input; see
`examples/privatejwt-files-values.yaml`.

The file reader keeps the existing `hcv:<mount>/data/<path>#<key>` syntax, handle records,
authorization checks and RPC statuses. The parser deliberately splits at the first `/data/` for
backward compatibility with existing Vault references, including logical paths that contain
`data/`. Therefore files-mode configuration rejects mounts containing an internal `/data/` or
ending in `/data`; rename that mount (for example, use `platform/kv`) so the mapping round-trips
through the reference syntax. Vault-mode configuration and existing Vault references are
unaffected.

Each configured field maps to one file below one of `reader.files.mountRoots`. The Bridge opens
the file on every resolve and returns valid UTF-8 bytes as a string without trimming, so a
trailing newline is significant. It does not use `cache.ttl`. A mapped file is limited to 1 MiB to
bound resolver memory use, and one files-mode Resolve batch is limited to 16 MiB cumulatively.
Concurrent files-mode Resolve calls share a 64 MiB response-payload reservation budget. The
initial reservation waits when the budget is occupied and is canceled by the request context. If a
CSI or Agent rotation makes a response grow after the initial reservation, the additional
reservation is non-blocking: insufficient remaining budget fails immediately with
`ResourceExhausted`, preventing requests that already hold budget from waiting on one another.
Reservations are released when the RPC completes, including response encoding. This is a
response-payload budget, not a hard process-memory ceiling. Missing, empty, non-regular, unmapped,
invalid-UTF-8 and oversized individual files remain invalid-data failures; valid batches over
16 MiB and requests over the shared budget fail with `ResourceExhausted`. Mount roots and mappings
are deployment configuration only; file contents are never copied to the ConfigMap, logs or object
store.

For Secrets Store CSI, apply `examples/files-csi-secretproviderclass.yaml`, customize its provider
settings, and use `examples/files-csi-values.yaml`. The credential directory is mounted only in
credential-bridge and intentionally has no `subPath`, preserving the CSI `..data` symlink swap
used for atomic rotation.

For Vault Agent, apply `examples/files-vault-agent-configmap.yaml` and use
`examples/files-vault-agent-values.yaml`. This example declares Vault Agent as a Kubernetes native
sidecar under `initContainers` with `restartPolicy: Always`. It precedes credential-bridge, and
its startup probe does not succeed until the first nonempty rendered file exists; Kubernetes
therefore does not start the following credential-bridge init sidecar early. The example gives the
memory-backed rendered volume 32 MiB of headroom for a rendered file, its replacement during
rotation, and additional mapped files; size it for the largest expected set of templates. The
projected Vault JWT is mounted only in Agent, while the rendered volume is mounted only in Agent
and credential-bridge.

The Agent example is explicit rather than annotation-injected. Vault Injector pre-population
mutates existing init containers and can add secret mounts more broadly than this chart's
credential boundary. If an operator uses Injector instead, inspect the fully mutated Pod and treat
those generated mounts as part of the security review; do not assume annotations restrict the
volume to the Bridge.

## PostgreSQL ObjectStore

The PostgreSQL values example requires a Bridge image containing this backend. The chart default
`appVersion` includes it; set `driver.image.tag` to a compatible image if you pin an older tag.

Create the DSN Secret from a protected file so its bytes do not pass through Helm values or a
ConfigMap:

```sh
kubectl -n openshell create secret generic tenant-a-bridge-postgres \
  --from-file=dsn=/secure/path/postgres.dsn
```

Set `storage.backend: postgres`, point `storage.postgres.existingSecret` and `secretKey` at that
item, and run the same one-time `storage.initialize=true` Job. The DSN file must be nonempty, at
most 16 KiB, and contain no leading or trailing whitespace (including a newline). The database user
needs schema DDL for initialization and CRUD access for runtime; operators may use separate
credentials by replacing the Secret after initialization if both identities can read the
initialized schema. Initialization uses a session-level advisory lock pinned to one database
connection, so direct PostgreSQL and session pooling are supported; PgBouncer transaction pooling
is not supported for Bridge initialization.

The DSN and any HA, DNS, or proxy configuration must continue to resolve to the same logical
PostgreSQL database whose schema and KEK were validated. The Bridge reconnects according to the
supplied DSN but does not identify or reject a switch to an independent database; that boundary is
the operator's deployment responsibility. A single hostname is not, by itself, a guarantee of
backend identity. Multi-host or session-pooling configurations are supported only when every route
remains the same logical database.

PostgreSQL and SQLite implement the same conditional ObjectStore contract, including create-only
writes and resource-version updates and deletes. PostgreSQL startup requires
`credential_objects.payload` to be `BYTEA` or any domain chain based on `BYTEA`,
`resource_version` to be a PostgreSQL integer type or any domain chain based on one, and
`created_at`/`updated_at` to be TIMESTAMP or TIMESTAMPTZ (or compatible domains); incompatible
restored types such as NUMERIC or BIGINT timestamps are rejected without migration. PostgreSQL
expects `bridge_metadata` and `credential_objects` to resolve in the same `current_schema` during
startup; the Bridge then qualifies runtime metadata and object SQL to that selected schema, so a
later `search_path` change cannot redirect CRUD to another schema. A split-schema or partial
restore is rejected, and loss of the selected tables fails closed instead of falling back to older
tables. Set `search_path` consistently in the DSN and do not rely on a later fallback schema.

Changing `storage.backend` only chooses where subsequent Bridge records live. It does **not** copy
the encrypted records from the prior SQLite database. This release adds no migration utility;
MySQL remains deferred.

## Values

| Value | Purpose |
| --- | --- |
| `reader.backend` | `vault` (default) or `files`. Existing installs remain on direct Vault API access. |
| `reader.files.mountRoots`, `reader.files.mappings` | File trust roots and exact `{mount, path, key, file}` mappings. Required only for file mode. |
| `reader.files.volumes`, `volumeMounts`, `initContainers` | File-mode Pod additions. Mounts are added only to credential-bridge; native sidecars must list their own mounts. |
| `vault.address`, `vault.auth.mount`, `vault.auth.role`, `vault.auth.jwtAudience` | Vault address and existing Kubernetes auth settings; required only in Vault mode. `jwtAudience` is consumed by the projected token in the patch, not written into the driver config. |
| `vault.namespace`, `vault.allowedPrefixes` | Enterprise namespace and list of driver-readable `{mount, prefix}` pairs, including `private_key_jwt` input and stable output bindings. Mounts may have multiple segments. `prefix: ""` or `"*"` allows every path on that exact mount (Vault ACLs still apply); partial globs are unsupported. A prefix ending in `/` allows a directory; otherwise it matches one exact logical path. Quote empty and star values in YAML; prefixes omit the KV v2 `data/` route. An empty list denies all references. |
| `vault.auth.roles` | Map a workspace to its own Vault role, so Vault enforces per-workspace authorization with its own policies. A workspace absent here uses `vault.auth.role`. Each mapped role needs its own Vault policy and role binding. |
| `vault.tls.caPEM` or `vault.tls.existingConfigMap`, `vault.tls.key` | Private CA source. Inline CA PEM takes precedence. The ConfigMap is mounted, never created. |
| `vault.writeAllowedPrefixes` | Legacy Vault write-path setting kept for compatibility; `private_key_jwt` no longer writes access tokens to Vault and does not require it. |
| `vault.timeout`, `vault.failFast`, `vault.retry` | Vault timeout, startup policy, and auth backoff. |
| `cache.ttl`, `cache.maxEntries` | In-memory cache TTL and size for Vault mode; file mode always disables this cache and reopens files on each resolve. |
| `gatewayClient.target`, `existingSecret`, `certKey`, `keyKey`, `caKey`, `mountPath`, `serverName`, `timeout` | Local Gateway control-plane endpoint and client-mTLS Secret used by `private_key_jwt`. The Secret defaults to `tls.crt`, `tls.key`, `ca.crt`; `ca.crt` is projected only in same-CA mode. With `gatewayClient.serverCA`, the separate Secret or ConfigMap supplies server trust and the client Secret needs only cert/key. Bridge does not require a specific OU; the Gateway decides authorization. The client Secret mounts read-only at `mountPath` with mode `0440`, only into Bridge. `gateway.fsGroup` is required when `privateKeyJWT.enabled` or `vaultInject.enabled` is true. |
| `gatewayClient.serverCA.existingSecret`, `existingConfigMap`, `key` | Optional independent Gateway server trust CA. If omitted, the client Secret `ca.crt` is used only in same-CA mode; do not use a client CA as server trust when the chains differ. |
| `vaultInject.enabled` | Push mapped Vault value changes into Gateway provider credentials through the Gateway control API. Targets are the optional `inject` lists on tenant mapping entries (`PUT /api/v1/tenants`); the Bridge sends `UpdateProvider` with the entry's derived `hcv:` reference on first observation and on each change, retrying on the next mapping `rotation`. Requires `gatewayClient.existingSecret`, `gateway.fsGroup` and `reader.backend: vault`. See `examples/vault-inject-values.yaml`. |
| `privateKeyJWT.enabled`, `gatewayCredentialDriver`, `gatewayCredentialRuntime`, `providerPollInterval` | Enable Gateway-discovered `private_key_jwt` refresh. Each credential opts in with native `refresh.strategy: external` plus profile annotation `credentials.<name>.kind=private_jwt_refresh`. There is no deployment profile whitelist. `providerPollInterval` (default `60s`) is the global `ListProviders` interval. See `examples/privatejwt-profile.yaml`. |
| `driver.logLevel` | `debug`, `info` (default), `warn`, or `error`. Debug adds request and operation diagnostics and cache statistics without logging credentials, bodies, headers or Secret paths. |
| `storage.backend`, `storage.allowManaged`, `storage.initialize` | `sqlite` (default) or `postgres`, managed write opt-in (default `false`), and one-time schema Job opt-in (default `false`). The store backs the Identity Manager across restarts, so `files` mode keeps the configured backend and the Job is available there too; a `files` deploy needs a KEK Secret and, for `sqlite`, the chart-created PVC. |
| `storage.existingClaim` | SQLite-only existing PVC; empty makes the chart create `<release>-data`. |
| `storage.postgres.existingSecret`, `secretKey` | PostgreSQL-only Secret and item containing the DSN file bytes. |
| `storage.persistence.storageClass`, `size`, `accessModes` | For the chart-created PVC: StorageClass (empty = cluster default, `-` = `storageClassName: ""`), capacity (default `1Gi`) and access modes (default `ReadWriteOnce`). The PVC is annotated `helm.sh/resource-policy: keep`, so `helm uninstall` never deletes the encrypted database; its StorageClass and size cannot be changed by upgrading the release. |
| `storage.encryption.existingSecret`, `secretKey`, `kekId` | Existing KEK Secret, binary data item (default `kek`), and key ID (default `v1`). |
| `driver.image.repository`, `driver.image.tag` | Defaults to Docker Hub and the chart `appVersion`. To pin a digest, set `tag` to `<version>@sha256:<digest>`. |
| `driver.metricsAddress`, `driver.resources` | Private metrics listener (default `127.0.0.1:9091`; empty disables) and resource settings. |
| `tenant.admin.existingSecret`, `tokenKey`, `address` | Existing Secret holding the bearer token the tenant management API requires (default item `token`, listener `127.0.0.1:9092`). The listener stays off while `existingSecret` is empty: the driver refuses to start with `adminAddress` set and no token to read, and answers 401 everywhere without one. |
| `gateway.workloadName`, `gateway.containerName`, `gateway.fsGroup` | Patch target and Pod group override; unset defaults the Gateway Pod to `fsGroup: 65532`, the sidecar's group, which is what lets it read the KEK and admin-token Secrets. Required when `privateKeyJWT.enabled` or `vaultInject.enabled` is true so the Bridge can read the `0440` client-mTLS Secret. |
| `render.gatewayPatch` | Internal post-renderer setting. Do not enable on install. |
