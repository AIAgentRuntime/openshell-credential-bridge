# A. Let an agent open a Vault file

Complete [Vault file setup](vault-files.md) with `ROUTE=A` first. Keep the same terminal. You should have a working SecretProviderClass and a successful plain Pod check.

The result is a read-only file named `/etc/vault-secrets/service-token` in the agent container. Any process allowed to read that path can see the real bytes. Use a dedicated workspace and a non-sensitive test value. This path requires neither a provider credential nor OCB.

## 5. Check the mount options

```bash
kubectl get csidriver secrets-store.csi.k8s.io -o json | jq '.spec.volumeLifecycleModes'
helm get values "$RELEASE" -n "$GW_NS" -a -o json | jq '.server.drivers.kubernetes.allowDriverConfig'
kubectl -n "$NS" get secretproviderclass "$SPC"
```

Continue with a persistent volume claim (PVC) if you see `Persistent` and `true`.

If you only have `Ephemeral`, see the [inline alternative](#inline-alternative). If the second command returns `false`, the Gateway administrator must decide whether to allow driver configuration. Keep resource admission enabled.

For an unmodified Helm-managed Gateway with no other post-renderer, the administrator can enable the option with the following command. For an existing OCB installation include its usual post-renderer and values to preserve the sidecar. Record the old revision first.

```bash
helm upgrade "$RELEASE" "$GW_CHART" -n "$GW_NS" --version "$GW_VERSION" \
  --reuse-values --set server.drivers.kubernetes.allowDriverConfig=true --wait --timeout 5m
openshell --gateway "$GW" --workspace "$WS" provider list
```

If the CLI can no longer connect, check the Gateway CA, client certificate and selected alias before continuing.

## 6. Bind one read-only claim

The PV is cluster-wide. Its claim belongs to the runtime namespace. The workspace label is the OpenShell workspace **name**. Only the platform owner should assign approval labels. Use a unique volume name and handle for each workspace. Confirm the two names below are unused.

```bash
export PV="vault-files-$NS"
export CLAIM=vault-files-check
kubectl get pv "$PV" --ignore-not-found
kubectl -n "$NS" get pvc "$CLAIM" --ignore-not-found
```

If either object exists, choose new names first. The capacity is a binding requirement. CSI supplies the file at mount time.

```bash
cat > "$WORK/claim.yaml" <<EOF
apiVersion: v1
kind: PersistentVolume
metadata:
  name: $PV
spec:
  storageClassName: ""
  capacity: {storage: 1Mi}
  accessModes: [ReadWriteOnce]
  persistentVolumeReclaimPolicy: Retain
  claimRef: {namespace: "$NS", name: "$CLAIM"}
  csi:
    driver: secrets-store.csi.k8s.io
    volumeHandle: "$PV"
    readOnly: true
    volumeAttributes:
      secretProviderClass: "$SPC"
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $CLAIM
  namespace: $NS
  labels:
    openshell.ai/sandbox-attachable: "true"
    openshell.ai/sandbox-attachable-workspace: "$WS"
spec:
  storageClassName: ""
  volumeName: $PV
  accessModes: [ReadWriteOnce]
  resources:
    requests: {storage: 1Mi}
EOF
kubectl create -f "$WORK/claim.yaml"
kubectl -n "$NS" wait --for=jsonpath='{.status.phase}'=Bound "pvc/$CLAIM" --timeout=90s
```

If the claim stays Pending, compare the class, namespace, claim name and volume name. Do not proceed until it is Bound.

## 7. Create the sandbox

OpenShell's [Kubernetes driver](https://docs.nvidia.com/openshell/v0.1.11/how-it-works/sandboxes/runtimes) takes a PVC reference. Pass the JSON below to the CLI. Choose an image with `sh` and `cmp`.

Use a path allowed by the sandbox file policy. If needed, add the directory to the approved read-only paths in your full policy and pass `--policy ./policy.yaml` at creation.

```bash
export BOX=files-check
DC=$(cat <<EOF
{
  "kubernetes": {
    "volumes": [{
      "name": "vault",
      "persistent_volume_claim": {"claim_name": "$CLAIM", "read_only": true}
    }],
    "containers": {"agent": {"volume_mounts": [{
      "name": "vault", "mount_path": "/etc/vault-secrets", "read_only": true
    }]}}
  }
}
EOF
)
openshell --gateway "$GW" --workspace "$WS" sandbox create \
  --name "$BOX" --from "$AGENT_IMAGE" --detach --driver-config-json "$DC"
```

## 8. Check the agent and rotation

```bash
openshell --gateway "$GW" --workspace "$WS" sandbox get "$BOX"
kubectl -n "$NS" get pods -o custom-columns=NAME:.metadata.name,UID:.metadata.uid,ACCOUNT:.spec.serviceAccountName
```

Wait for the sandbox to run. Record its workload Pod UID and compare its account with `$SA`. If it differs, stop and review the role binding. Run the check **inside the sandbox**, so the sandbox file policy applies.

```bash
check_agent_file() {
  openshell --gateway "$GW" --workspace "$WS" sandbox exec -n "$BOX" -- \
    sh -ec 'test -r /etc/vault-secrets/service-token
            test ! -w /etc/vault-secrets/service-token
            printf %s "$1" | cmp - /etc/vault-secrets/service-token
            echo PASS' sh "$1"
}
check_agent_file stg-file-v1
```

Ask the Vault team to update only the synthetic field to `stg-file-v2`. Repeat the next check over several kubelet refresh cycles. A 30-second rotation interval is a minimum, not a delivery deadline. Check the UID again.

```bash
check_agent_file stg-file-v2
kubectl -n "$NS" get pods -o custom-columns=NAME:.metadata.name,UID:.metadata.uid
kubectl -n "$NS" get secretproviderclasspodstatuses
```

Success means two passes with the same workload Pod UID. Applications that keep an open file descriptor may need to reopen the file. See [CSI rotation](https://secrets-store-csi-driver.sigs.k8s.io/topics/secret-auto-rotation).

- **Create rejected** — check driver configuration, resource admission labels and the namespace of the claim. A raw `csi` volume in driver JSON is unsupported.
- **Pod stuck starting** — check `kubectl -n "$NS" describe pod POD_NAME` for mount events and the node's provider readiness.
- **Mounted but access denied** — check file mode and sandbox policy separately. Recreate this test sandbox with the approved policy if a live policy change did not take effect.
- **Stale bytes** — check rotation, `requiresRepublish` and the provider status. Mount the directory without `subPath`.

## Inline alternative

If the platform already injects inline CSI volumes at **workload Pod admission**, skip steps 6–7. Have the platform owner scope the mutation to a dedicated test workload in the approved runtime namespace. Never select every sandbox in a shared namespace. The effective Pod must contain the following settings. Replace the class name if changed. This is a Pod fragment for the admission owner, not a file to apply or pass to OpenShell.

```yaml
spec:
  volumes:
    - name: vault-inline
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes:
          secretProviderClass: tenant-a-bridge-credentials
  containers:
    - name: agent
      volumeMounts:
        - name: vault-inline
          mountPath: /etc/vault-secrets
          readOnly: true
```

```bash
export BOX=files-check
openshell --gateway "$GW" --workspace "$WS" sandbox create \
  --name "$BOX" --from "$AGENT_IMAGE" --detach
```

Confirm the volume on the actual workload Pod and repeat step 8. If there is no approved injection mechanism, the platform team must provide one before using this route.

## Use a real file

After both checks pass, see [PEM certificates and agent configuration](vault-file-formats.md). The examples use new filenames and a separate class.

## Remove the test

Delete only the sandbox and resources created for this exercise. Wait for the workload Pod to disappear. For inline injection, ask the platform owner to remove the test rule and skip both storage deletes.

```bash
openshell --gateway "$GW" --workspace "$WS" sandbox delete "$BOX"
kubectl -n "$NS" get pods
```

```bash
kubectl -n "$NS" delete pvc "$CLAIM"
kubectl delete pv "$PV"
```

Delete the class with `kubectl -n "$NS" delete secretproviderclass "$SPC"` only after its last consumer is gone. Delete `files-discovery` if you created it. If you changed the Gateway setting solely for this test, restore its previous value through the original release process. Leave shared CSI components installed.
