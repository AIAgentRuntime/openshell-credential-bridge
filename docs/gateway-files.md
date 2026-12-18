# B. Read a mounted Vault file through OCB

Complete [Vault file setup](vault-files.md) with `ROUTE=B` first. Keep the same terminal. Use a dedicated staging Gateway with **no existing Bridge** and a default StorageClass. This walkthrough changes the default credential driver and restarts Gateway. Do not switch an active broker installation in place.

CSI mounts a directory in the `credential-bridge` container. OCB reads a file for each requested field and sends its text to Gateway. The sandbox does not receive a file.

**Isolation.** All workspaces served by this reader share its file mappings. Use separate installations for different trust boundaries. For per-workspace Vault identities use the [broker guide](../charts/openshell-credential-bridge/README.md).

## 5. Prepare one Helm values file

Choose an approved Bridge image with the files reader. The example uses a published image that includes the optional template filters. Replace it with a mirrored image if required. Keep the values file for future upgrades.

```bash
export IMAGE_REPO=docker.io/laiks/openshell-credential-bridge
export IMAGE_TAG=sha-90bedcd7fd55
export VALUES="$WORK/files.yaml"
cp "$CHART/examples/files-csi-values.yaml" "$VALUES"
yq -i '
  .driver.image.repository = strenv(IMAGE_REPO) |
  .driver.image.tag = strenv(IMAGE_TAG) |
  .gateway.workloadName = strenv(WORKLOAD) |
  .gateway.containerName = strenv(GW_CONTAINER) |
  .reader.files.volumes[0].csi.volumeAttributes.secretProviderClass = strenv(SPC) |
  .reader.files.mappings[0].mount = strenv(MOUNT) |
  .reader.files.mappings[0].path = strenv(DOC) |
  .reader.files.mappings[0].key = strenv(FIELD) |
  .vault.allowedPrefixes[0].mount = strenv(MOUNT) |
  .vault.allowedPrefixes[0].prefix = strenv(DOC)
' "$VALUES"
helm lint "$CHART" -f "$VALUES"
helm template bridge "$CHART" -n "$NS" -f "$VALUES" --set render.gatewayPatch=true \
  --show-only templates/gateway-patch.yaml > "$WORK/patch.yaml"
yq '.spec.template.spec.initContainers[] | select(.name == "credential-bridge") | .volumeMounts' "$WORK/patch.yaml"
```

Expect `/var/run/credential-files/csi` mounted read-only. The preview includes both workload types. The post-renderer selects the matching name. Keep these four representations aligned.

| Setting | Example |
| --- | --- |
| Vault provider path and key | `secret/data/tenant-a/service` and `token` |
| CSI file name (`objectName`) | `service-token` |
| OCB mapping | `secret` + `tenant-a/service` + `token` → `/var/run/credential-files/csi/service-token` |
| OpenShell provider value | `hcv:secret/data/tenant-a/service#token` |

If you change `objectName`, update the filename in `reader.files.mappings[0].file` and in the verification commands below. Keep the directory unchanged.

The files reader still checks `vault.allowedPrefixes`. The exact document path above and the file mapping must both match. Do not set `broker.enabled` or `tenant.workspaces`.

The example enables managed values for Gateway-owned credentials. Files must be nonempty UTF-8 up to 1 MiB each. Newlines are preserved.

## 6. Initialize storage once

```bash
helm list -n "$NS"
kubectl -n "$NS" get pvc
kubectl -n "$NS" get secret tenant-a-bridge-kek --ignore-not-found
kubectl get storageclass
```

If the release, key or database already exists, stop and identify its owner. On a fresh installation, create the encryption key once and wait for the initialization Job. The second command that uses Helm removes the Job. Keep a backup of the key together with its database.

```bash
set -o pipefail
openssl rand 32 | kubectl -n "$NS" create secret generic tenant-a-bridge-kek --from-file=kek=/dev/stdin
helm install bridge "$CHART" -n "$NS" -f "$VALUES" \
  --set storage.initialize=true --wait --wait-for-jobs --timeout 5m
kubectl -n "$NS" get jobs,pvc
```

Expect a completed Job and a Bound claim. This PVC holds the reference database. CSI supplies the separate credential directory.

```bash
helm upgrade bridge "$CHART" -n "$NS" -f "$VALUES" --wait
```

## 7. Attach OCB to the Gateway

Use the Gateway's existing chart. The overlay sets one replica and the Bridge socket. The patch uses group 65532 and a native sidecar. Confirm the Gateway can run with these settings and that the cluster supports native sidecars. If your deployment already needs a post-renderer, have its owner compose both patches before proceeding.

```bash
helm upgrade "$RELEASE" "$GW_CHART" -n "$NS" --version "$GW_VERSION" \
  --reuse-values -f "$CHART/examples/openshell-values.yaml" \
  --post-renderer "$CHART/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$CHART" \
  --post-renderer-args=-f --post-renderer-args="$VALUES" \
  --wait --timeout 5m
kubectl -n "$NS" rollout status "$KIND/$WORKLOAD" --timeout=5m
kubectl -n "$NS" get pods
read -r -p 'Gateway Pod name: ' POD
kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.uid}{"\n"}{.spec.serviceAccountName}{"\n"}'
kubectl -n "$NS" exec "$POD" -c credential-bridge -- \
  /openshell-credential-bridge --probe-socket /run/openshell/credential-bridge.sock
```

Record the Pod UID. Confirm the same service account as the probe. Verify the **file** first. This uses the stock Bridge image and synthetic text. Only the comparison result appears on screen.

```bash
check_bridge_file() {
  kubectl -n "$NS" exec "$POD" -c credential-bridge -- sh -ec \
    'test -r /var/run/credential-files/csi/service-token
     test ! -w /var/run/credential-files/csi/service-token
     sha256sum /var/run/credential-files/csi/service-token' |
    awk '{print $1}' | grep -qx "$(printf %s "$1" | openssl dgst -sha256 | awk '{print $NF}')" &&
    echo PASS
}
check_bridge_file stg-file-v1
```

If this fails, inspect the Pod's mount events, class name and file permissions before continuing. Do not use `subPath` on the credential directory. Linux needs `openat2` support for CSI symlinks under the configured mount root.

## 8. Verify a provider read through Gateway

Use a new test profile and provider. Use a workspace where you may import profiles. This profile has no outbound endpoints. It is only for an operator read check.

```bash
cat > "$WORK/file-probe.yaml" <<'EOF'
id: file-probe
display_name: File probe
category: other
credentials:
  - name: api_token
    env_vars: [QA_TOKEN]
    required: true
    auth_style: bearer
    header_name: authorization
endpoints: []
EOF
openshell --gateway "$GW" --workspace "$WS" profile lint -f "$WORK/file-probe.yaml"
openshell --gateway "$GW" --workspace "$WS" profile import -f "$WORK/file-probe.yaml"
openshell --gateway "$GW" --workspace "$WS" provider create \
  --name files-check --type file-probe --credential "QA_TOKEN=hcv:$KV_PATH#$FIELD"
```

Creating the provider stores a reference. To prove the value resolves, have an authorized operator use `grpcurl` with a Gateway operator client certificate. Ordinary CLI access may not authorize this RPC. Check that `grpcurl -help` lists `-authority` before continuing.

The example assumes Gateway listens on port 8080 with mTLS. Set `TLS_NAME` to a DNS name in the Gateway server certificate. Keep shell tracing disabled.

```bash
export CERT_DIR=/secure/path/to/operator
export TLS_NAME=localhost
kubectl -n "$NS" port-forward "pod/$POD" 18080:8080 >"$WORK/forward.log" 2>&1 &
PF_PID=$!
```

Wait for `Forwarding from` in `$WORK/forward.log`. Run the function from the repository root. It compares one synthetic field in memory. A successful command prints `PASS`. No output means the comparison did not pass.

```bash
check_gateway_value() {
  grpcurl -cacert "$CERT_DIR/ca.crt" -cert "$CERT_DIR/client.crt" \
    -key "$CERT_DIR/client.key" -authority "$TLS_NAME" \
    -import-path ./proto -proto openshell.proto \
    -d "$(jq -nc --arg ws "$WS" '{workspaceScope:{workspace:$ws},name:"files-check",credentialKeys:["QA_TOKEN"]}')" \
    127.0.0.1:18080 openshell.v1.OpenShell/GetProviderCredentials |
    jq -e --arg expected "$1" '.credentials.QA_TOKEN.value == $expected' >/dev/null &&
    echo PASS
}
check_gateway_value stg-file-v1
```

Expect `PASS`. A permission error on the RPC can mean the client is not an operator. A missing field after a successful file check usually means the reference and mapping differ. `ocbctl get values` checks a different API and cannot prove this read.

## 9. Verify rotation and clean up

Ask the Vault owner to change the synthetic field to `stg-file-v2`. Repeat the following checks over several CSI refresh cycles without restarting the Pod or updating the provider.

```bash
check_bridge_file stg-file-v2
check_gateway_value stg-file-v2
kubectl -n "$NS" get pod "$POD" -o jsonpath='{.metadata.uid}{"\n"}'
```

Expect two passes and the original UID. If only the file changed, confirm the active reader and the precise mapping. This check covers a fresh Gateway request. Existing sandbox processes may keep prior credentials.

```bash
kill "$PF_PID"
openshell --gateway "$GW" --workspace "$WS" provider delete files-check
openshell --gateway "$GW" --workspace "$WS" profile delete file-probe
```

For certificates and JSON configuration, see [file formats and decoding](vault-file-formats.md).

To keep the installation, retain `files.yaml` and `spc.yaml` in your deployment configuration and repeat the post-renderer on every Gateway upgrade. Never rerun initialization for a normal upgrade.

To undo a disposable install, first remove test providers and confirm no other credentials depend on OCB. Check Helm history for intervening changes. Restore the recorded Gateway revision before removing Bridge resources.

```bash
helm history "$RELEASE" -n "$NS"
read -r -p 'Gateway revision recorded before this exercise: ' PREVIOUS
helm rollback "$RELEASE" "$PREVIOUS" -n "$NS" --wait --timeout 5m
kubectl -n "$NS" rollout status "$KIND/$WORKLOAD"
helm uninstall bridge -n "$NS"
kubectl -n "$NS" delete secretproviderclass "$SPC"
```

The retained PVC and encryption key belong together. Leave them intact for recovery. Leave the shared CSI driver and provider installed.
