# Installing into an OpenShell Gateway — cluster procedure and verification

Tested 2026-12-14 on the two-node `192.168.5.190` cluster (vm01 control-plane,
vm02 worker, Kubernetes v1.37.2, Debian 12, containerd, `local-path`
StorageClass) against a real OpenShell Gateway install and a Vault `1.20.1` dev
server. [Proof of concept](#proof-of-concept-record) below records what was
actually built and observed; the rest of the document is the procedure.
Substitute your own names, addresses and image tags.

Host names, tenant names and secrets below are placeholders.

## What the install actually does

The chart ships two kinds of object, and which ones appear depends on one flag:

| Invocation | Objects |
| --- | --- |
| `helm install <bridge> <chart>` | ConfigMap (the driver YAML), PVC (SQLite mode), optional CA ConfigMap, optional `init-storage` Job |
| `helm template ... --set render.gatewayPatch=true` | Nothing applied. A strategic-merge patch for the Gateway workload, consumed by `post-renderer/inject-sidecar.sh` |

The patch is what puts the driver inside the Gateway Pod: a `credential-bridge`
native sidecar (an init container with `restartPolicy: Always`), a
`credential-bridge-socket-setup` init container, a memory-backed `emptyDir` for
the Unix socket, and the projected service-account token Vault authenticates
with. The Gateway container gets the same socket mounted, plus its own projected
Kubernetes token so it keeps API access after `automountServiceAccountToken: false`.

The Gateway is reached through the chart, never by hand-editing its
StatefulSet: the post-renderer runs `kubectl kustomize` over the Gateway
manifests and the patch, so a future `helm upgrade` of either chart re-applies
it.

That only holds if a Helm release owns the Gateway. A Gateway applied with
`kubectl apply` has no release, and the first `helm upgrade --install` that
tries to adopt it fails on every pre-existing object with `missing key
"meta.helm.sh/release-name"`. Annotate each one first — every namespace- and
cluster-scoped object the Gateway chart renders, including the `Role`,
`RoleBinding`, `NetworkPolicy` and `certgen` `Job`s that are easy to forget:

```sh
for r in statefulset service serviceaccount secret configmap role rolebinding; do
  for n in $(kubectl -n <ns> get "$r" -o name | grep -F <gateway-release> | cut -d/ -f2); do
    kubectl -n <ns> annotate "$r/$n" \
      meta.helm.sh/release-name=<gateway-release> \
      meta.helm.sh/release-namespace=<ns> --overwrite
  done
done
```

`helm upgrade --install` then adopts them in place. Note that Helm does not
reconcile a workload whose spec changed while the old pod still runs: after the
first adoption, delete the pod once so the StatefulSet recreates it from the
release's spec.

## Prerequisites

1. A Gateway workload to patch. Note its name, kind and container name —
   `gateway.workloadName` and `gateway.containerName` must match.
2. An existing Vault Kubernetes auth role and policy. The chart does not create
   them; it only points at them (`vault.auth.mount`, `vault.auth.role`).
3. Two Secrets in the Gateway's namespace:
   - the KEK: exactly **32 raw bytes** under `storage.encryption.secretKey`.
     The driver reads it with `io.ReadFull` into a 33-byte buffer and fails on
     anything else, so a text-encoded key will not load.
   - the admin token, if `tenant.admin.existingSecret` is set.
4. A CA ConfigMap if Vault speaks TLS with a private CA
   (`vault.tls.existingConfigMap` / `key`, or inline `vault.tls.caPEM`).

## Procedure

### 1. Install the Bridge

```sh
helm install bridge charts/openshell-credential-bridge \
  -n openshell -f bridge-values.yaml --set storage.initialize=true
# bootstrap done — turn it off again so no later upgrade can re-run the Job
helm upgrade bridge charts/openshell-credential-bridge \
  -n openshell -f bridge-values.yaml --set storage.initialize=false
```

This creates the ConfigMap and the SQLite PVC. The driver does not run yet —
it runs inside the Gateway Pod. `--init-storage` is the only step that writes
the schema, so it runs once here rather than at every sidecar start; check the
result with `ls -l /data` inside the sidecar once it is up (a 16 KiB
`credentials.db` owned by the sidecar's gid, not a 0-byte file).

### 2. Render the patch and inject it

```sh
helm upgrade --install <gateway-release> <openshell-chart> \
  -n openshell -f gateway-values.yaml \
  --post-renderer "$chart/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$chart.tgz" \
  --post-renderer-args=-f --post-renderer-args=bridge-values.yaml
```

Two things about that command, both learned the hard way:

- **Helm 3 only.** `--post-renderer` takes an executable path on Helm 3; Helm 4
  resolves it exclusively as a plugin and rejects the script with
  `plugin: {Name: ... Type:postrenderer/v1} not found`. On Helm 4 either use
  Helm 3 for this one command, or apply the patch by hand with `kubectl
  kustomize`. The rendered release manifest does contain the sidecar — check
  with `helm get manifest <gateway-release> | grep credential-bridge`.
- **The Bridge values file must be passed as
  `--post-renderer-args=-f --post-renderer-args=<file>`, before the positional
  chart argument.** Helm reads `--post-renderer-args` as taking a value, so a
  bare `-f` swallows the next token; and a positional that follows another
  positional is read as a repo reference. The renderer re-renders the Bridge
  chart with those values, so they must be the same ones the Bridge was
  installed with.

`inject-sidecar.sh` re-renders the Bridge chart with
`render.gatewayPatch=true`, splits the patch per workload kind (kustomize
rejects a multi-document patch carrying a target selector), and refuses to
proceed unless exactly one Gateway workload matched. If it prints
`expected exactly one Gateway workload named ...`, the name or kind is wrong.

### 3. Verify

```sh
kubectl -n openshell get pod <gateway-pod>          # 2/2, both containers Ready
kubectl -n openshell logs <gateway-pod> -c credential-bridge
kubectl -n openshell exec <gateway-pod> -c credential-bridge -- \
  /openshell-credential-bridge --probe-socket /run/openshell/credential-bridge.sock
```

The sidecar's own liveness and readiness probes already run that probe, so a
Ready container means the driver accepted the configuration, opened its store
and bound the socket.

## Proof of concept record

A working install, kept running on the cluster so it can be re-inspected.

### Environment

| | |
| --- | --- |
| Cluster | `192.168.5.190`, vm01 (control-plane, 192.168.5.221) + vm02 (worker), Kubernetes v1.37.2, containerd, `local-path` StorageClass |
| Namespaces | `openshell` (Gateway + Bridge), `t-00000-os-1-rt` and `t-00000-os-1-rt1` (workspaces) |
| Gateway release | `t-00000-os-1-gw`, revision 2, `deployed`, chart `openshell-0.0.0`, rendered from `/root/os-src/deploy/helm/openshell` |
| Gateway workload | StatefulSet `t-00000-os-1-gw-openshell`, pod on vm02, image `quay.io/ai-openshell/gateway:0.1.11` |
| Bridge release | `bridge`, revision 1, `deployed`, chart `openshell-credential-bridge-0.3.3` |
| Bridge objects | ConfigMap `bridge-openshell-credential-bridge-config`, PVC `bridge-openshell-credential-bridge-data` (1 Gi, `local-path`, bound on vm02) |
| Driver image | `192.168.5.221:5000/credential-bridge-go:t-00000`, built on 190 with the chart's `Dockerfile` (CGO enabled) |
| Vault | `vault.vault-demo.svc.cluster.local:8443`, dev server, Kubernetes auth role `t-00000-os-1-gw`, CA from ConfigMap `vault-ca` |
| Tooling | Helm **3.19.2** at `/usr/local/bin/helm3` (the node's default `helm` is 4.3.3 and cannot run the post-renderer) |

### What the Gateway Pod looks like

`t-00000-os-1-gw-openshell-0`, `2/2 Running`, `fsGroup: 65532`:

| Container | Image | Notes |
| --- | --- | --- |
| `credential-bridge-socket-setup` (init) | driver image | `mkdir -p /socket/openshell; chmod 2750` on the socket `emptyDir` |
| `credential-bridge` (init, `restartPolicy: Always`) | driver image | `--config /etc/openshell/credential-bridge.yaml`; requests 20m/32Mi, limits 1/128Mi |
| `openshell-gateway` | `gateway:0.1.11` | mounts the same socket volume at `/run/openshell`, `subPath: openshell`, as the sidecar does |

Startup, verbatim from the sidecar:

```
{"level":"INFO","msg":"tenant management API listening","address":"127.0.0.1:9092"}
{"level":"INFO","msg":"credential driver ready","reader_backend":"vault","fail_fast":false}
{"level":"INFO","msg":"credential driver listening"}
```

Steady state, from the same container, several times a second — the Gateway is
polling the driver over the socket and getting `OK`:

```
{"level":"INFO","msg":"credential rpc","rpc":"GetCapabilities","code":"OK","duration":6979}
```

Storage, inside the sidecar:

```
$ ls -l /data
-rw------- 1 65532 65532 16384 credentials.db
-rw------- 1 65532 65532 32768 credentials.db-shm
-rw------- 1 65532 65532     0 credentials.db-wal
```

The 0-byte WAL is normal — the store opens SQLite in WAL mode and checkpoints on
close. A 0-byte `credentials.db` is not: that is the failed-`init-storage`
signature described below.

### What was verified

| # | What | Result |
| --- | --- | --- |
| 1 | Rendered ConfigMaps accepted by the driver | **Pass.** All five `examples/*-values.yaml` render to YAML that `config.Load` + `Validate` accept, both plain and with `render.gatewayPatch=true`. `vault.auth.jwtAudience` is consumed by the projected token in the patch, not written into the driver config — the driver's strict schema has no such field and would reject it. |
| 2 | Tenant mappings persist and survive a restart | **Pass.** `PUT /api/v1/tenants` with two tenants returned 204; after killing and restarting the driver, `GET /api/v1/tenants` returned the same two tenants. |
| 3 | Foreign service-account JWT encrypted at rest | **Pass.** The `bridge.tenant-mapping` row holds an envelope (`algorithm: AES-256-GCM`, `key_encryption_key_id: v1`, `wrapped_dek`, `value`), not JSON. The literal JWT and the strings `namespace`/`sa` do not appear anywhere in the SQLite file or its WAL. |
| 4 | Admin-token mount works in a real container | **Pass, after a chart fix.** `/etc/credentials-admin/token` is present and readable by uid 65532; the driver logs `tenant management API listening`. |
| 5 | Sidecar injection brings up a Gateway Pod | **Pass.** The patched workload runs `credential-bridge-socket-setup` then the native sidecar, which logs `credential driver ready` / `credential driver listening` with the socket at `/run/openshell/credential-bridge.sock`. |
| 6 | Gateway talks to the sidecar over the socket | **Pass.** The Gateway's `[openshell.credential_drivers.credential-bridge]` table points at that socket; the sidecar's log shows `GetCapabilities` returning `OK` continuously. |
| 7 | The install is Helm-owned and re-applies on upgrade | **Pass.** `helm3 -n openshell upgrade -i t-00000-os-1-gw … --post-renderer inject-sidecar.sh` recreated the StatefulSet from the release with the sidecar intact, and `helm get manifest` contains it. |
| 8 | A Vault *read* returns a secret | **Not verified.** The dev server's certificate SANs do not cover `vault.vault-demo.svc.cluster.local`, so authentication fails with `tls_hostname_mismatch` and the driver retries with backoff. The driver reached the TLS stage and failed closed, which is the correct behaviour; the read path itself is untested. |
| 9 | Tenant onboarding through the admin API against this install | **Not run.** Verified in #2 against a cloned driver, not against this release. |

Also confirmed while testing the management API: no token → 401, wrong token →
401, correct token → 200; an empty `mapping` is rejected with 400;
`DELETE /api/v1/tenants/<ns>` returns 204 and drops that tenant from the list.

### What the install took, in order

1. Build the driver image **with CGO** on 190 (`docker build --build-arg
   VERSION=t-00000 -f Dockerfile.go`), then `docker save` + `ctr -n k8s.io
   images import` on both VMs. Push to a registry the nodes can reach
   (`192.168.5.221:5000`) rather than relying on the import surviving kubelet's
   image GC.
2. Create the two Secrets (32-byte KEK, admin token) and the `vault-ca`
   ConfigMap in `openshell`.
3. `helm3 -n openshell install bridge <chart> -f bridge-values.yaml` with
   `storage.initialize=true`, then set it back to `false` and upgrade. The
   resulting `credentials.db` is 16 KiB and owned by 65532:65532.
4. Render the Gateway chart with `-n openshell` and the `gatewayConfig` driver
   table, and install it **through the post-renderer** so the release owns the
   sidecar. If a Gateway is already running un-managed, annotate its objects
   first (above) and delete its pod once after the first adoption.
5. Verify: `kubectl -n openshell get pod <gateway-pod>` shows `2/2`, and the
   sidecar's probe (`--probe-socket`) exits 0.

## Reinstall: tenant t-00000 (2026-12-14)

The Gateway was reinstalled under the tenant's own names, and the previous
throwaway Gateway, its PVC and the probe namespaces were removed.

| Thing | Name |
| --- | --- |
| Bridge release / namespace | `bridge` in `openshell` (chart defaults: ConfigMap `bridge-openshell-credential-bridge-config`, PVC `bridge-openshell-credential-bridge-data`) |
| Gateway workload | StatefulSet `t-00000-os-1-gw-openshell`, container `openshell-gateway` |
| Gateway release namespace | `openshell` — render and apply with `-n openshell`, the chart derives the sandbox namespace, gRPC endpoint and Service names from it |
| Gateway image | `quay.io/ai-openshell/gateway:0.1.11` (`global.image.tag`; the chart's `appVersion` is `0.0.0`, which does not exist) |
| Driver image | `192.168.5.221:5000/credential-bridge-go:t-00000` |
| Workspaces | namespaces `t-00000-os-1-rt` (default) and `t-00000-os-1-rt1`, both labelled `openshell.ai/workspace=true` |

`examples/t-00000-values.yaml` holds the Bridge values for this install. Render
the Bridge chart under its **own** release name: the Gateway chart already
renders `<gateway-release>-config`, and a Bridge `fullnameOverride` matching it
would make the two ConfigMaps collide.

The result is a `2/2 Running` Gateway Pod whose sidecar logs
`credential driver ready` / `credential driver listening` and answers
`GetCapabilities` over the shared socket; see the
[proof of concept record](#proof-of-concept-record) for what is running.

### The driver image must be built with CGO

The chart's `Dockerfile` builds with `CGO_ENABLED=1` because the SQLite driver
is `mattn/go-sqlite3`. A `CGO_ENABLED=0` build still compiles and runs, but
every SQLite open fails: go-sqlite3's no-cgo stub returns
`Binary was compiled with 'CGO_ENABLED=0'`, which the store collapses into
`credential storage unavailable` — and the `--init-storage` Job has already
left a 0-byte `credentials.db` behind, so the sidecar then fails on the same
error for a different reason. Delete the 0-byte file, rebuild with CGO, and
re-run `--init-storage` before expecting the sidecar to start.

### The Gateway needs an external driver table, not just the driver name

`credential_drivers: [credential-bridge]` selects the driver by name; the
Gateway also requires the runtime table:

```yaml
gatewayConfig:
  openshell.credential_drivers.credential-bridge:
    transport: uds
    socket_path: /run/openshell/credential-bridge.sock
```

`startup_timeout_secs` belongs to the `command` transport and is rejected for
`uds`. Use the runtime key names (`allow_driver_config`,
`operator_namespace_label`, `workspace_mode`) in `gatewayConfig`: the chart
passes them through verbatim, and the legacy `server.drivers.kubernetes.*`
spellings are *added* next to them, which the Gateway rejects as unknown
fields.

## What the run found

### A file `subPath` mount inside another volume breaks the container

Mounting the admin token as a `subPath` **file** under the KEK's directory:

```yaml
- name: credential-bridge-kek
  mountPath: /etc/credentials          # a Secret volume
- name: credential-bridge-admin-token
  mountPath: /etc/credentials/admin-token   # a file from another Secret
  subPath: admin-token
```

fails at container creation, and the sidecar never starts:

```
OCI runtime create failed: runc create failed: unable to start container process:
error during container init: error mounting
".../volume-subpaths/credential-bridge-admin-token/credential-bridge/5"
to rootfs at "/etc/credentials/admin-token": ... not a directory
```

kubelet bind-mounts each `mountPath` onto the rootfs in order, so a file inside
another volume's `mountPath` has no parent directory to land in. The chart now
mounts the admin token at its own directory, `/etc/credentials-admin`, and the
driver reads `adminTokenFile` from there. Keep every secret mount at a distinct
top-level path.

### The admin token's projected key name must match `adminTokenFile`

The chart mounts the admin-token Secret at `/etc/credentials-admin` and the
driver reads `server.adminTokenFile`. Those two names have to agree, and they
did not: the volume projected the Secret key as `admin-token` while the config
pointed at `/etc/credentials-admin/token`. The mount succeeded and the driver
then failed closed at startup with `admin token file`, so the sidecar never
came up. The chart now projects the key as `token`, matching the config.

### The sidecar cannot read a Secret unless the Pod sets `fsGroup`

Secret and ConfigMap volumes are owned by root with mode `0440`/`0400`. The
sidecar runs as uid **and** gid 65532, so it can only open them when the
kubelet has chowned the volume to a group it belongs to — which happens only
when the Pod spec sets `fsGroup`. During this run the chart left the Gateway's
own `fsGroup` (1000) in place, so the sidecar started and then died with:

```
credential driver failed reason="invalid credential encryption key"
```

which is `crypto.Load` failing to *read* `/etc/credentials/kek`, not a wrong
key. With `fsGroup: 65532` on the same Pod spec the sidecar reads the mount and
starts; without it, it does not. That is the fix the chart now carries.

The chart now defaults the patched Gateway Pod to `fsGroup: 65532` instead of
leaving the Gateway's own `fsGroup` alone. Four things follow:

- The Gateway container joins the Bridge's group rather than the Bridge joining
  the Gateway's. A Gateway that depends on its previous `fsGroup` (upstream
  ships `1000`) has to say so with `gateway.fsGroup`, and `bridge.securityContext`
  has to move with it.
- The ConfigMap no longer depends on `fsGroup` at all: the chart projects the
  driver config with `defaultMode: 0444`. Secrets stay `0440`/`0400` — world-readable
  KEK material is not a trade worth making — so they still need the group.
- The SQLite volume needs the same group. `init-storage` writes the database as
  gid 65532, and the sidecar can only open it when the volume is group-owned by
  65532 — another reason the Job and the sidecar must share one `fsGroup`.
- `make chart-check` now fails if the rendered patch loses its `fsGroup`, so
  this cannot regress silently.

### The driver rejects a plaintext Vault address on purpose

Pointing `vault.address` at `http://vault.vault-demo.svc:8200` fails closed:

```
credential driver failed reason="unencrypted Vault connections are restricted to loopback"
```

Only loopback HTTP is accepted (`internal/config`). Use HTTPS plus a CA, or
port-forward to `127.0.0.1`.

### The KEK must be 32 raw bytes

`crypto.Load` reads into a `keySize+1` buffer and requires exactly 32 bytes with
`io.ErrUnexpectedEOF`. A 48-byte or text-encoded value fails with
`invalid credential encryption key` at startup, before any storage is touched.

### The Gateway's own driver wiring must be replaced

An OpenShell install that already runs a driver (for example the Rust
`openshell-vault-bridge`) keeps its `command`, `args` and `socket_path` in
`gatewayConfig`. The patch adds the Go sidecar and mounts the socket at
`/run/openshell/credential-bridge.sock`; unless the Gateway's
`openshell.credential_drivers.credential-bridge` block is repointed at that
socket and stripped of the old command, the Gateway keeps talking to the old
driver and the sidecar's socket goes unused.

## Teardown

```sh
helm3 -n openshell uninstall <gateway-release>   # removes the patch with the Gateway
helm3 -n openshell uninstall bridge              # removes ConfigMap, CA ConfigMap, Job
```

The SQLite PVC carries `helm.sh/resource-policy: keep`, so it survives both.
Delete it by hand only when the encrypted database is meant to go.

Removing the adoption annotations is the reverse of adding them, and only
matters if you are going to `kubectl apply` the objects again:

```sh
kubectl -n openshell annotate <kind>/<name> meta.helm.sh/release-name- meta.helm.sh/release-namespace- --overwrite
```

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `expected exactly one Gateway workload named ...` | `gateway.workloadName` does not match, or the workload is neither a Deployment nor a StatefulSet |
| Pod stuck in `ContainerCreating` with a missing-ConfigMap event | `vault.tls.existingConfigMap` names a ConfigMap that does not exist in the Gateway's namespace; the chart mounts it but does not create it |
| Sidecar `CrashLoopBackOff` with `invalid configuration document` | The rendered YAML was edited by hand or a value has the wrong YAML type; the driver rejects unknown fields and coerced scalars |
| `invalid credential encryption key` although the Secret holds 32 bytes | The Pod's `fsGroup` is not 65532, so the root-owned `0440` Secret volume is unreadable by the sidecar. Leave `gateway.fsGroup` unset, or set it to the sidecar's group |
| `admin token file` at startup | The admin-token Secret's projected key name does not match `server.adminTokenFile`; the chart projects it as `token` |
| Sidecar `Init:ImagePullBackOff` although the image is on both nodes | kubelet GCs images no Pod references (`imageMinimumGCAge: 2m`, `nodeStatusMaxImages: 50` on this cluster), so a tag that was imported by hand can vanish between runs. Re-import it, or keep the image in the node's registry |
| `credential storage unavailable` | Three causes, in the order they bite: the driver image was built without CGO (see above), the SQLite volume is not writable by the sidecar (`storage.initialize=true` runs an `init-storage` Job whose `fsGroup` matches the sidecar's, but a pre-existing volume may still need its ownership fixed), or a 0-byte `credentials.db` was left behind by a failed `--init-storage` run |
| Gateway never reads the socket | The Gateway's own `credential_drivers.credential-bridge` block still points at the old driver — see above |
| `is not a built-in credential driver and has no [openshell.credential_drivers.…] table` | `credential_drivers` names the driver but the `openshell.credential_drivers.<name>` table with `transport = "uds"` and `socket_path` is missing |
| `unknown field` in `[openshell.drivers.kubernetes]` | Legacy `server.drivers.kubernetes.*` spellings were set alongside the runtime keys in `gatewayConfig`; the chart renders both |
| `plugin: {Name: … Type:postrenderer/v1} not found` | Helm 4. `--post-renderer` only accepts a plugin there; run Helm 3 for the install, or apply the patch by hand |
| `"helm upgrade" requires 2 arguments` | The Bridge values file was passed after the positional chart argument, or as a bare `--post-renderer-args -f`; see step 2 |
| `missing key "meta.helm.sh/release-name"` on install | The Gateway was applied with `kubectl` and has no release; annotate its objects first |