# OpenShell Credential Bridge chart

This chart installs the Bridge configuration and, when enabled, a one-time
SQLite initialization Job. Its post-renderer injects a native sidecar into the
unmodified OpenShell v0.1.11 Gateway chart.

## Prerequisites

- Kubernetes 1.29 or later with native sidecars enabled, Helm 3, and `kubectl`
  for the post-renderer's local Kustomize step.
- One active Gateway replica, no autoscaling, and a tenant-specific
  filesystem PVC with SQLite-compatible locking, either existing
  (`storage.existingClaim`) or created by the chart from `storage.persistence`.
  Keep it separate from the Gateway database. Prefer `ReadWriteOncePod` if the
  CSI driver supports it.
- An existing Secret with `kek` containing **exactly 32 raw random bytes**.
  Provision it from a protected binary file using `--from-file=kek=/secure/path/kek`
  or your secret-management system. The mounted bytes, not Kubernetes' YAML
  representation, must be raw. Do not use `--from-literal`, hex, base64 text,
  a trailing newline, or Helm values for key material.
- A Vault Kubernetes auth role bound to the Gateway Pod's exact namespace and
  ServiceAccount and the Vault audience (`vault` in the example). Grant only
  KV v2 data-path `read` under the allowed prefix, plus the normal permissions
  for token maintenance. Supply a Vault CA ConfigMap for a private CA or omit
  it to use system trust.

Use the upstream Gateway's Pod `fsGroup` (default `1000`) for the socket and
volume. If you use a different group, set `gateway.fsGroup` to that same
value in the Bridge chart so the bootstrap Job can write the PVC. The PVC
must be writable by the Bridge UID/GID or `fsGroup`.

## Bootstrap and install

In the Gateway namespace, start with `examples/bridge-values.yaml`, edit it for
your tenant, and save it as `bridge-values.yaml`. Use an available Bridge
image and set `storage.allowManaged: true` to support Gateway-generated
credentials. For a new empty database, enable and wait for the bootstrap Job
**before** starting the Gateway:

```sh
chart=charts/openshell-credential-bridge
helm upgrade --install bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=true --wait --wait-for-jobs
# Remove the completed Job and keep bootstrap disabled for ordinary operation.
helm upgrade bridge "$chart" -n openshell -f bridge-values.yaml \
  --set storage.initialize=false
```

Do not enable bootstrap for an existing database. The Job mounts configuration,
PVC and KEK; it has no socket and no ServiceAccount token and does not contact
Vault. If normal startup refuses missing storage or a wrong KEK, recover the
matching PVC and KEK rather than enabling bootstrap on an existing tenant.

Install OpenShell with your normal Gateway values and this example overlay.
The post-renderer must receive the same Bridge release name, chart and values:

```sh
helm upgrade --install openshell oci://quay.io/ai-openshell/charts/openshell \
  --version 0.1.11 -n openshell \
  -f "$chart/examples/openshell-values.yaml" \
  --post-renderer "$chart/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$chart" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml
```

Use the post-renderer on each Gateway upgrade. The v0.1.11 source chart is
also available at `deploy/helm/openshell` in the upstream checkout; use
the matching Gateway image version if rendering that source chart directly.
The patch targets `gateway.workloadName` and `gateway.containerName`. The
example selects `credential-bridge` as the sole credential owner and disables
autoscaling. The patch sets one replica and uses `Recreate` for a Deployment
to avoid overlapping writers. Use a fresh credential store, not a Gateway
with previously issued handles.

The Vault-audience JWT, KEK, and SQLite PVC are mounted only in the Bridge in
the Gateway Pod. The patch disables automatic token mounting and explicitly
restores the Gateway's Kubernetes API token, CA, and namespace files at
their normal location; it does not change the Gateway peer token, TLS, RBAC,
or persistent Gateway volumes. If a custom Gateway Pod includes additional
containers relying on a default token mount, supply their own explicit
mounts. Restrict Pod egress to the destinations the Gateway needs, Vault,
and DNS. Do not mount the socket in a sandbox.

A non-root init container prepares the private socket directory. The
Bridge's `--probe-socket` startup probe blocks Gateway startup until
negotiation succeeds. With `vault.failFast: false`, the Bridge starts after
database validation and retries Vault in the background. ConfigMap changes
from the Bridge chart trigger a rollout when the Gateway is rendered again;
restart deliberately after changing an external CA ConfigMap.

## Values

| Value | Purpose |
| --- | --- |
| `vault.address`, `vault.auth.mount`, `vault.auth.role`, `vault.auth.jwtAudience` | Vault address and existing Kubernetes auth settings. |
| `vault.namespace`, `vault.allowedPrefixes` | Enterprise namespace and list of allowed `{mount, prefix}` pairs. Mounts may have multiple segments. `prefix: ""` or `"*"` allows every path on that exact mount (Vault ACLs still apply); partial globs are unsupported. A prefix ending in `/` allows a directory; otherwise it matches one exact logical path. Quote empty/star values in YAML; prefixes omit the KV v2 `data/` route. An empty list denies all references. |
| `vault.tls.caPEM` or `vault.tls.existingConfigMap`, `vault.tls.key` | Private CA source. Inline CA PEM takes precedence. |
| `vault.timeout`, `vault.failFast`, `vault.retry` | Vault timeout, startup policy, and auth backoff. |
| `cache.ttl`, `cache.maxEntries` | In-memory cache TTL and size; `0s` disables caching. |
| `driver.logLevel` | `debug`, `info` (default), `warn`, or `error`. Debug adds request/operation diagnostics and cache statistics without logging credentials, bodies, headers or Secret paths. |
| `storage.existingClaim`, `storage.allowManaged`, `storage.initialize` | Existing PVC (empty: the chart creates `<release>-data`), managed write opt-in (default `false`), and one-time Job opt-in (default `false`). |
| `storage.persistence.storageClass`, `size`, `accessModes` | For the chart-created PVC: StorageClass (empty = cluster default, `-` = `storageClassName: ""`), capacity (default `1Gi`) and access modes (default `ReadWriteOnce`). The PVC is annotated `helm.sh/resource-policy: keep`, so `helm uninstall` never deletes the encrypted database; its StorageClass and size cannot be changed by upgrading the release. |
| `storage.encryption.existingSecret`, `secretKey`, `kekId` | Existing KEK Secret, binary data item (default `kek`), and key ID (default `v1`). |
| `driver.image.repository`, `driver.image.tag` | Defaults to Docker Hub and the chart `appVersion`. To pin a digest, set `tag` to `<version>@sha256:<digest>`. |
| `driver.metricsAddress`, `driver.resources` | Private metrics listener (default `127.0.0.1:9091`; empty disables) and resource settings. |
| `gateway.workloadName`, `gateway.containerName`, `gateway.fsGroup` | Patch target and optional Pod group override. |
| `render.gatewayPatch` | Internal post-renderer setting. Do not enable on install. |
