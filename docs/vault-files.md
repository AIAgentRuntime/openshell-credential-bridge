# Mount a Vault field as a file in staging

**Where should the file appear?** Pick one row. Follow steps 1–4 here, then open just the guide in that row.

| Goal | Where the file appears | Finish here |
| --- | --- | --- |
| My agent opens a certificate or configuration file by path | Inside the sandbox at `/etc/vault-secrets/service-token` | [A. Mount a sandbox file](sandbox-files.md) |
| My OpenShell provider uses an `hcv:` credential | Inside the Gateway Pod's OCB container only | [B. Read a mounted file through OCB](gateway-files.md) |

**Other setups.** See [Vault Agent files](advanced.md#mounted-credential-files) or the [workspace broker](../charts/openshell-credential-bridge/README.md) for per-workspace Vault roles without CSI. A provider credential, including a decoded PEM, never creates a sandbox file.

## Who does what?

| Person | Task |
| --- | --- |
| Workspace user | Choose the target, create the test sandbox or provider, then check the result. |
| Vault owner | Bind a read-only role to the consuming account, create the test field and rotate it once. |
| Cluster administrator | Check or install CSI, approve the volume and run the probe. |
| Gateway operator | Review Helm changes and verify provider reads over mTLS for route B. |

If your account only has read access, share the relevant steps with the owners. You do not need a Vault admin token.

## 1. Identify the target

Before you start, check that you have the following.

- An existing OpenShell Kubernetes Gateway, an accessible workspace and Vault KV v2. The examples target OpenShell 0.1.11.
- Bash, Helm 3, kubectl, jq, [yq v4](https://github.com/mikefarah/yq) and a signed-in OpenShell CLI.
- For route B, OpenSSL, [grpcurl](https://github.com/fullstorydev/grpcurl) and an authorized Gateway operator for the final read.

Run each block separately from the repository root in **one Bash session**. If a check fails, fix that step before continuing.

```bash
kubectl config current-context
helm version --short
helm list -A
kubectl get deployment,statefulset -A
kubectl api-resources --api-group=agents.x-k8s.io
openshell gateway list
```

Confirm the intended context and an installed Agent Sandbox controller with its Sandbox API. If you cannot list all namespaces, ask the operator for the release details.

Replace the values on the right. `WS` is the OpenShell workspace. `RUNTIME_NS` is the namespace where its workload Pods run. They may differ. Use a dedicated staging workspace with synthetic data.

```bash
export ROUTE=A                    # A = sandbox, B = Gateway
export GW=staging                 # CLI gateway alias
export GW_NS=openshell            # Gateway namespace
export RELEASE=openshell          # Gateway Helm release
export KIND=statefulset           # or deployment
export WORKLOAD=openshell         # Kubernetes workload name
export GW_CONTAINER=openshell-gateway
export AGENT_IMAGE=nvcr.io/nvidia/base/ubuntu:24.04
export GW_CHART=oci://quay.io/ai-openshell/charts/openshell
export GW_VERSION=0.1.11          # match your installed chart
export WS=team-a
export RUNTIME_NS=team-a
export CSI_NS=secrets-store
export CHART="$PWD/charts/openshell-credential-bridge"
umask 077
export WORK=$(mktemp -d)
echo "$WORK"
case "$ROUTE" in A|B) echo "Selected $ROUTE" ;; *) echo "Stop and set ROUTE to A or B" ;; esac
helm status "$RELEASE" -n "$GW_NS"
helm history "$RELEASE" -n "$GW_NS"
kubectl -n "$GW_NS" get "$KIND/$WORKLOAD" \
  -o jsonpath='{.spec.template.spec.containers[*].name}{"\n"}'
openshell --gateway "$GW" --workspace "$WS" provider list
```

Record the current Gateway revision for rollback. Use the original chart source, version, values and any required post-renderer on every upgrade. If the release is managed by GitOps, apply the same changes to its source. An upgrade can restart Gateway.

**Find the identity that will read Vault.** For A, use an existing disposable sandbox in the target workspace. Use the same image and settings you plan to use for the mount.

**Route A only, if you need a new test sandbox.** Skip this command for B.

```bash
openshell --gateway "$GW" --workspace "$WS" sandbox create \
  --name files-discovery --from "$AGENT_IMAGE" --detach
```

**Both routes.** Identify the service account below. For A, choose the workload Pod that belongs to your test sandbox.

```bash
if [ "$ROUTE" = A ]; then
  export NS="$RUNTIME_NS"
  kubectl -n "$NS" get pods -l openshell.ai/boundary-role=workload \
    -o custom-columns=NAME:.metadata.name,ACCOUNT:.spec.serviceAccountName
  read -r -p 'Workload Pod name (not the supervisor): ' SOURCE_POD
  export SA=$(kubectl -n "$NS" get pod "$SOURCE_POD" -o jsonpath='{.spec.serviceAccountName}')
else
  export NS="$GW_NS"
  export SA=$(kubectl -n "$NS" get "$KIND/$WORKLOAD" -o jsonpath='{.spec.template.spec.serviceAccountName}')
fi
echo "Vault must trust $NS / $SA"
kubectl -n "$NS" get serviceaccount "$SA"
```

Stop if the account is missing, changes for every Pod, or is shared with workloads that must not see the file. Ask the platform owner for a stable, isolated identity.

A CSI mount uses the **consuming Pod's service account**. The Vault provider can request a Pod-bound JWT even when automatic token mounting is disabled. Do not put a Vault token in a Pod, Helm values or the provider DaemonSet.

## 2. Ask the Vault team for one test field

Use this example as a request. You only need Kubernetes login and read permission. The Vault team prepares and later rotates the test value.

| Item | Example |
| --- | --- |
| Vault endpoint reachable from provider Pods | `https://vault.example.com:8200` |
| Kubernetes auth mount, role and audience | `kubernetes`, `team-a-files`, `vault` |
| Role binding | Exact namespace and service account from step 1 |
| KV v2 read permission | `path "secret/data/tenant-a/service" { capabilities = ["read"] }` |
| Field and initial test text | `token` containing exactly `stg-file-v1` with no newline |
| Second test text, only during rotation | `stg-file-v2` |

Use a dedicated document. Vault authorizes the whole document. For a certificate use **PEM text**, including its header, footer and line breaks. By default CSI writes the field as supplied. Use the synthetic test first, then [adapt it to a PEM certificate or agent configuration](vault-file-formats.md).

```bash
export VAULT_URL=https://vault.example.com:8200
export AUTH_MOUNT=kubernetes
export VAULT_ROLE=team-a-files
export AUDIENCE=vault
export MOUNT=secret
export DOC=tenant-a/service
export FIELD=token
export SPC=tenant-a-bridge-credentials
export KV_PATH="$MOUNT/data/$DOC"
echo "Vault API path /v1/$KV_PATH"
echo "Provider reference hcv:$KV_PATH#$FIELD"
```

For `/v1/global/kv/data/team/app`, use `MOUNT=global/kv` and `DOC=team/app` if the Vault team confirms that mount. Recompute `KV_PATH` after changes. Set a Vault Enterprise namespace separately in step 4.

## 3. Check or install the CSI components

The CSI driver mounts the directory. The Vault provider fetches the field. Both run on the nodes and usually belong to the cluster team.

```bash
kubectl get csidriver secrets-store.csi.k8s.io --ignore-not-found -o yaml
kubectl get crd secretproviderclasses.secrets-store.csi.x-k8s.io --ignore-not-found
kubectl get daemonset -A | awk '/secrets-store|vault-csi/'
```

| What you see | What to do |
| --- | --- |
| Driver and provider already installed | Check the settings below, then go to [step 4](#4-prove-a-plain-pod-can-read-the-field). |
| Neither installed | Ask the cluster administrator to follow the Helm steps below. |
| Only one installed | Have the administrator install only the missing component. |

Check the existing installation with your platform team.

- Both DaemonSets must be ready on the target nodes.
- The provider must authenticate as the consuming Pod. A static provider token would invalidate this check.
- Route A needs `Persistent` in `spec.volumeLifecycleModes`. Route B needs `Ephemeral`. The plain Pod probe also uses `Ephemeral`.
- Rotation needs `requiresRepublish: true` and driver rotation enabled.

**Do not delete a shared CSIDriver** to change its immutable modes. Ask the cluster owner for a supported installation or use the [inline alternative](sandbox-files.md#inline-alternative) for A.

### New cluster only

Only a platform administrator should run this section. Use a dedicated namespace approved for privileged CSI workloads. Install only missing components. The default driver chart advertises only `Ephemeral`. For A this example adds `Persistent` at initial install, as a staging compatibility option. Confirm your platform supports static CSI volumes before using it.

```bash
helm repo add csi-secrets-store https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts
helm repo add hashicorp https://helm.releases.hashicorp.com
helm repo update
# Skip this line if the platform owner already provisioned the namespace.
kubectl create namespace "$CSI_NS"
cat > "$WORK/csi-modes" <<'SH'
#!/usr/bin/env bash
set -eu
yq '(. | select(.kind == "CSIDriver" and .metadata.name == "secrets-store.csi.k8s.io") | .spec.volumeLifecycleModes) = ["Ephemeral", "Persistent"]' -
SH
chmod +x "$WORK/csi-modes"
CSI_ARGS=()
if [ "$ROUTE" = A ]; then CSI_ARGS=(--post-renderer "$WORK/csi-modes"); fi
helm install secrets-store csi-secrets-store/secrets-store-csi-driver \
  -n "$CSI_NS" --version 1.6.2 --set enableSecretRotation=true \
  --set rotationPollInterval=30s "${CSI_ARGS[@]}" --wait --timeout 5m
```

If you used the post-renderer, save it outside the temporary directory and reuse it for future upgrades. Install the provider for the **existing** Vault server. This example assumes a CA already trusted by the provider. For a private CA, include the optional CA block below before the Helm install.

```bash
cat > "$WORK/provider.yaml" <<EOF
global:
  externalVaultAddr: "$VAULT_URL"
server:
  enabled: false
  serviceAccount:
    create: false
  authDelegator:
    enabled: false
injector:
  enabled: false
csi:
  enabled: true
  image:
    tag: "1.7.4"
  agent:
    enabled: false
EOF
```

Only for a private CA, run this block. Use the public CA certificate, never a private key.

```bash
kubectl -n "$CSI_NS" create configmap files-vault-ca --from-file=ca.crt=./ca.crt
cat >> "$WORK/provider.yaml" <<'EOF'
  volumes:
    - name: vault-ca
      configMap: {name: files-vault-ca}
  volumeMounts:
    - name: vault-ca
      mountPath: /etc/vault-ca
      readOnly: true
EOF
export PROVIDER_CA=/etc/vault-ca/ca.crt
```

```bash
helm install vault-provider hashicorp/vault --version 0.32.0 \
  -n "$CSI_NS" -f "$WORK/provider.yaml" --wait --timeout 5m
kubectl -n "$CSI_NS" get daemonsets
kubectl get csidriver secrets-store.csi.k8s.io -o yaml
```

Expect ready counts to match desired counts. The [Vault provider](https://developer.hashicorp.com/vault/docs/deploy/kubernetes/csi) needs access to Kubernetes TokenRequest or an appropriate token supplied by CSI. Keep the provider's Helm RBAC under platform control.

## 4. Prove a plain Pod can read the field

A SecretProviderClass tells the node which Vault field to fetch. Create it in the consuming Pod's namespace. For an existing provider with a private CA, set `PROVIDER_CA` to its **in-container** CA path. Set `VAULT_ENTERPRISE_NS` only if required.

```bash
cat > "$WORK/spc.yaml" <<EOF
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: $SPC
spec:
  provider: vault
  parameters:
    vaultAddress: "$VAULT_URL"
    vaultAuthMountPath: "$AUTH_MOUNT"
    roleName: "$VAULT_ROLE"
    audience: "$AUDIENCE"
    objects: |
      - objectName: service-token
        secretPath: "$KV_PATH"
        secretKey: "$FIELD"
EOF
if [ -n "${PROVIDER_CA:-}" ]; then
  yq -i '.spec.parameters.vaultCACertPath = strenv(PROVIDER_CA)' "$WORK/spc.yaml"
fi
if [ -n "${VAULT_ENTERPRISE_NS:-}" ]; then
  yq -i '.spec.parameters.vaultNamespace = strenv(VAULT_ENTERPRISE_NS)' "$WORK/spc.yaml"
fi
kubectl -n "$NS" create -f "$WORK/spc.yaml"
```

Use an approved diagnostic image with `sh`, `cmp` and `sleep`. Only an operator authorized to run a Pod with this service account should do this. If namespace policy forbids a probe Pod, have the platform operator perform the check.

```bash
kubectl -n "$NS" create -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: vault-file-check
spec:
  serviceAccountName: $SA
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: probe
      image: busybox:1.37
      command: ["sleep", "900"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: ["ALL"]}
      volumeMounts:
        - {name: files, mountPath: /check, readOnly: true}
  volumes:
    - name: files
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes:
          secretProviderClass: $SPC
EOF
kubectl -n "$NS" wait --for=condition=Ready pod/vault-file-check --timeout=2m
kubectl -n "$NS" exec vault-file-check -- sh -ec \
  'printf %s stg-file-v1 | cmp - /check/service-token && echo PASS'
```

Expect `PASS`. The check compares every byte without printing the field. If it fails, inspect `kubectl -n "$NS" describe pod vault-file-check` before touching OpenShell.

| Symptom | Check first |
| --- | --- |
| Provider not found | Same node, shared provider directory and `vault.sock` |
| Login denied | Auth mount, role, Pod account, namespace, JWT audience and TokenRequest permissions |
| Login succeeds but read returns 403 | Exact KV v2 policy including `data/` |
| 404 or missing field | Mount, path and field spelling. Omit `/v1/` from `secretPath` |
| TLS or DNS error | Provider network, CA path and certificate hostname |
| File exists but comparison fails | Extra newline, Base64 text, or unreadable file for UID 65532 |

Remove only the probe. Keep the class and the current shell.

```bash
kubectl -n "$NS" delete pod vault-file-check
```

Continue to **[A. Sandbox file](sandbox-files.md)** or **[B. Gateway credential](gateway-files.md)**.
