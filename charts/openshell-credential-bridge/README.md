# Install the workspace broker with Helm

This guide is for the platform administrator. It adds OpenShell Credential Bridge (OCB) to a Helm-managed Gateway as a sidecar, a second container in the same Pod. You maintain **one file, `broker.yaml`**. Helm builds the internal configuration.

**Every `hcv:` read requires the workspace Broker**, including a private-key JWT signing-key read.
The chart defaults to `broker.enabled: false`, which disables HCV. Start with
the [Broker values](examples/workspace-policy-values.yaml). For a previous deployment,
follow the [migration guide](../../README.md#migrate-to-broker-only-hcv) and build
a clean values file. Preserve your existing storage settings and encryption key.
For an initialized store, use the existing-release upgrade command in step 4 before upgrading the Gateway.

Application users can go directly to the [Provider guide](../../docs/workspace-broker.md).

## Before you start

Use a test Gateway running OpenShell 0.1.11 with one replica, no autoscaling and no existing provider handles owned by another credential driver. The upgrade restarts the Pod and selects OCB as the credential driver. Plan a migration separately for existing providers.

Have the following ready.

- Kubernetes 1.29 or newer with native sidecars enabled, a default StorageClass and a Gateway that already admits the intended workspace.
- Bash, Helm **3** with `--post-renderer-args`, kubectl with Kustomize, OpenSSL and [yq v4](https://github.com/mikefarah/yq). Run commands from the repository root in the same Bash session. The post-renderer runs the executable named `helm`.
- A Bridge image built from this checkout or a release supporting Broker-only HCV. [Build one if needed](../../docs/advanced.md#build-a-bridge-image). Check that your worker can pull it.
- The [Vault team's answers](../../docs/enterprise-hcv-tenancy.md). The target namespace and its service account must already exist. The Gateway Pod needs network access to DNS, the Kubernetes API and Vault.

## 1. Find your Gateway

```bash
kubectl config current-context
helm version --short
helm list -A
kubectl get deployment,statefulset -A
```

If the version is 4 and your machine also has `helm3`, make Helm 3 available to both the shell and the post-renderer for this session.

```bash
HELM_TOOLS="$(mktemp -d)"
ln -s "$(command -v helm3)" "$HELM_TOOLS/helm"
export PATH="$HELM_TOOLS:$PATH"
helm version --short
```

Look up the namespace, Helm release and workload name. They may differ. Replace the sample values below. Use `deployment` instead of `statefulset` when appropriate.

```bash
NS=openshell
RELEASE=openshell
KIND=statefulset
WORKLOAD=openshell
CHART=charts/openshell-credential-bridge
GATEWAY_CHART=oci://quay.io/ai-openshell/charts/openshell

helm status "$RELEASE" -n "$NS"
kubectl -n "$NS" get "$KIND" "$WORKLOAD" \
  -o jsonpath='{.spec.template.spec.serviceAccountName}{"\n"}{.spec.template.spec.containers[*].name}{"\n"}'
```

The first line from kubectl is the Gateway account. The second lists container names. Use a dedicated Gateway account. Stop if the workload uses the shared default account. Use the same upstream chart and version as the existing release. For a local copy of the 0.1.11 chart, set `GATEWAY_CHART` to its directory.

## 2. Edit one file

For a new installation, copy the [starter file](examples/workspace-policy-values.yaml) once. Keep it for upgrades.

```bash
cp -n "$CHART/examples/workspace-policy-values.yaml" broker.yaml
```

Open `broker.yaml` and replace the sample values.

| Setting | What to enter |
| --- | --- |
| `driver.image.repository` and `tag` | Your published Bridge image, split before the tag |
| `gateway.workloadName` and `containerName` | The workload and Gateway container from step 1 |
| `vault.address` | Base URL including any proxy path. Omit the final `/v1` |
| `broker.enabled` | Set to `true` for HCV. Provide 1–256 unique entries in `tenant.workspaces` |
| `broker.audience` | The audience accepted by your Vault login role |
| `tenant.workspaces[].workspace` | Exact OpenShell workspace and target Kubernetes namespace |
| `tenant.workspaces[].sa` | The service account in that target namespace |
| `tenant.workspaces[].role` | Vault Kubernetes login role for that account |

Vault ACLs grant access to whole KV documents. Separate fields with different
access requirements into different documents. The Gateway Pod uses its own
projected token to request a workspace token. Only the workspace token is used
for Vault login.

### Choose refresh settings

Keep both settings at `0s` for an initial request-only deployment.

- Set `broker.requestTTL` to a positive duration up to `24h` to reuse cached
  fields. Subsecond durations such as `500ms` are valid. A hit never extends
  the deadline. Once expired, the field requires a successful Vault read.
- Set `broker.checkInterval` to `1s`–`24h` for background checks on one local
  Gateway/Bridge pair. Configure `gatewayClient.existingSecret`, server trust,
  the Gateway certificate name and `gateway.fsGroup: 65532`. Use the
  [refresh values](examples/hcv-refresh-values.yaml) with the
  [Profile](examples/hcv-refresh-profile.yaml). Set `stable_placeholder: true`
  before launching the sandbox process.
- For [private-key JWT](examples/privatejwt-values.yaml), also configure
  Gateway client mTLS and enable the external driver and CredentialRuntime.
  The Profile's `refresh_before` controls token renewal independently.

See [refresh and delivery](../../docs/refresh.md) for retry and revocation limits.

If required, add `vault.namespace` for Vault Enterprise or `vault.auth.mount` for a custom Kubernetes login mount. The default mount is `kubernetes`. For a private CA, uncomment the two TLS lines and run the following with the CA certificate supplied by your Vault team.

```bash
kubectl -n "$NS" create configmap ocb-vault-ca --from-file=ca.crt=./ca.crt
```

Keep `storage.encryption.existingSecret` at `bridge-kek` for this walkthrough. There is no management API, field registration or static-role mode. Confirm that Helm renders both the identity list and the Gateway patch before changing the workload.

```bash
helm lint "$CHART" -f broker.yaml
helm template bridge "$CHART" -n "$NS" -f broker.yaml | grep -A 10 'broker:'
helm template bridge "$CHART" -n "$NS" -f broker.yaml --set render.gatewayPatch=true \
  --show-only templates/gateway-patch.yaml | grep -E 'kind: (Deployment|StatefulSet)|image:'
```

Expect `broker.enabled: true`, your workspace binding and your image. This checks configuration syntax. It does not contact Vault.

## 3. Grant access to one service account

The Gateway needs permission to request a temporary token for the selected workspace account. The chart leaves that permission to the cluster administrator.

The following commands read one explicitly selected workspace from your file and generate a [Role and RoleBinding](examples/broker-rbac.yaml) for review. Use the exact workspace name from the list. Repeat for each workspace.

```bash
export WS=t-00000-os-1-rt # Replace with the exact tenant.workspaces workspace.
export NS
export GW_SA="$(kubectl -n "$NS" get "$KIND" "$WORKLOAD" -o jsonpath='{.spec.template.spec.serviceAccountName}')"
SA="$(yq -e -r '.tenant.workspaces[] | select(.workspace == strenv(WS)) | .sa' broker.yaml)"
export SA
kubectl -n "$WS" get serviceaccount "${SA:?No matching workspace in broker.yaml}"
kubectl -n "$NS" get serviceaccount "$GW_SA"
yq '.metadata.namespace = strenv(WS) |
    (select(.kind == "Role") | .rules[0].resourceNames[0]) = strenv(SA) |
    (select(.kind == "RoleBinding") | .subjects[0].name) = strenv(GW_SA) |
    (select(.kind == "RoleBinding") | .subjects[0].namespace) = strenv(NS)' \
    "$CHART/examples/broker-rbac.yaml" > "rbac-$WS.yaml"
cat "rbac-$WS.yaml"
```

Check both namespaces, the target account in `resourceNames` and the Gateway account under `subjects`. Apply the file only when they match. The command expects the name `ocb-broker` to be available for this installation in that namespace.

```bash
kubectl apply -f "rbac-$WS.yaml"
kubectl auth can-i create "serviceaccounts/$SA" --subresource=token \
  -n "$WS" --as="system:serviceaccount:$NS:$GW_SA"
```

Expect `yes`. The check requires impersonation permission. Ask a cluster administrator to run it if your own account lacks that permission.

## 4. Install or upgrade the Bridge release

For a **new** Bridge only, create its encryption key and initialize its empty store. If the Secret, release or storage already exists, stop and check ownership before proceeding. Keep a protected backup of the key with the matching database. Changing the key makes old references unusable.

```bash
openssl rand 32 | kubectl -n "$NS" create secret generic bridge-kek --from-file=kek=/dev/stdin
helm install bridge "$CHART" -n "$NS" -f broker.yaml \
  --set storage.initialize=true --wait --wait-for-jobs --timeout 5m
```

For both new and existing Bridge releases, apply the clean values to the Bridge ConfigMap before rolling out the Gateway. On a new install this also removes the one-time Job. On an existing install use the original storage and KEK with initialization disabled.

```bash
helm upgrade bridge "$CHART" -n "$NS" -f broker.yaml --set storage.initialize=false --wait
```

The Bridge itself starts with the Gateway in step 5. The persistent volume holds reference records. Temporary login tokens and Vault values stay in memory.

## 5. Attach the Bridge to the Gateway

The overlay selects the credential driver and its Unix socket. The post-renderer adds the sidecar. Helm keeps your existing release values with `--reuse-values`. Check that the Pod's volumes work with the chart's default group ID 65532. The patch sets one replica and uses the Recreate strategy for Deployments.

```bash
helm upgrade "$RELEASE" "$GATEWAY_CHART" -n "$NS" --version 0.1.11 \
  --reuse-values -f "$CHART/examples/openshell-values.yaml" \
  --post-renderer "$CHART/post-renderer/inject-sidecar.sh" \
  --post-renderer-args bridge --post-renderer-args "$CHART" \
  --post-renderer-args=-f --post-renderer-args=broker.yaml \
  --wait --timeout 5m
kubectl -n "$NS" rollout status "$KIND/$WORKLOAD" --timeout=5m
kubectl -n "$NS" get pods
```

Look for both Gateway and `credential-bridge` to be ready. A Gateway with no other sidecars should show `2/2`. Use the [verification checklist](../../docs/gateway-install-verification.md) to test a real read and a denied read. Pod readiness alone cannot prove access to the document.

## Add or remove a workspace

For a new workspace, add one `{workspace, sa, role}` entry under `tenant.workspaces`. Repeat step 3 for that namespace. For removal, block access in Gateway and Vault first and remove the entry. Review the matching RoleBinding separately.

Apply the updated values and repeat **step 5**. Use the same file and post-renderer on future Gateway upgrades so the sidecar stays attached. Skip key creation and initialization.

```bash
helm upgrade bridge "$CHART" -n "$NS" -f broker.yaml --wait
```

For storage alternatives and token exchange, see [advanced options](../../docs/advanced.md).
