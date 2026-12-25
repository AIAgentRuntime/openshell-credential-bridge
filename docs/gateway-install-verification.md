# Verify a Gateway installation

For an isolated test, see the [Broker lab](policy-lab.md). For an existing installation, continue in the same shell as the [Helm guide](../charts/openshell-credential-bridge/README.md). You need the Gateway namespace in `NS` and workload name and type in `WORKLOAD` and `KIND`.

## 1. Is the sidecar running?

```bash
kubectl -n "$NS" rollout status "$KIND/$WORKLOAD" --timeout=5m
kubectl -n "$NS" get pods,pvc
kubectl -n "$NS" get jobs
```

Find the Gateway Pod. With no extra sidecars, expect `2/2 Running`. The Bridge volume should be `Bound`. The initialization Job may already be gone after the second Helm command.

```bash
read -r -p "Gateway Pod name: " POD
kubectl -n "$NS" logs "$POD" -c credential-bridge --tail=20
kubectl -n "$NS" exec "$POD" -c credential-bridge -- \
  /openshell-credential-bridge --probe-socket /run/openshell/credential-bridge.sock
```

A successful probe confirms that the private socket responds. It does not perform a Vault read.

## 2. Did the broker load the right workspace?

```bash
helm get manifest bridge -n "$NS" | grep -A 12 'broker:'
kubectl -n "$NS" get "$KIND" "$WORKLOAD" \
  -o jsonpath='{.spec.template.spec.serviceAccountName}{"\n"}'
```

Expect `broker.enabled: true` and the intended workspace entry. Check the actual Pod service account against the RoleBinding subject. Verify the account-specific TokenRequest permission using [step 3](../charts/openshell-credential-bridge/README.md#3-grant-access-to-one-service-account).

## 3. Can the application really read the field?

Use the [provider instructions](workspace-broker.md) with synthetic data. A successful save only means the reference was accepted. Request the credential through Gateway and check application behavior without printing the secret.

Repeat with a synthetic document that the same role must be denied. Expect `PermissionDenied` on resolution. If it succeeds, review all policies attached to that Vault role before connecting any real data.

## Common problems

| Symptom | First thing to check |
| --- | --- |
| Helm cannot find a post-renderer plugin | Put Helm 3 on PATH as `helm`. Run the command from the repository root. |
| Expected exactly one Gateway workload | Match the exact Deployment or StatefulSet name and the Gateway container name in your values. |
| Gateway rejects the driver or socket path | Include the [Gateway overlay](../charts/openshell-credential-bridge/examples/openshell-values.yaml) and post-renderer on each upgrade. Check that the mounted TOML is a regular file. |
| Unknown configuration field | Remove [retired settings](../README.md#migrate-to-broker-only-hcv) and verify both the sidecar and initializer use the same Broker-compatible image. |
| Pod is Pending or the Job cannot start | Check available storage, the default StorageClass, node placement and image pull events. |
| Credential storage unavailable | For a new empty store, run the one-time [initialization Job](../charts/openshell-credential-bridge/README.md#4-install-or-upgrade-the-bridge-release). For an existing store, check the claim, permissions and matching encryption key. |
| Socket directory must be private | Keep the chart’s socket setup container. For custom manifests use a private directory shared by Gateway and Bridge, with no permissions for other users. |
| Invalid encryption key | Check the Secret name and key `kek`, exactly 32 raw bytes, volume permissions and Pod group. Recover the original key for existing data. |
| Workspace is unknown | Check OpenShell admission, the exact namespace spelling and whether the Pod restarted with the updated bindings. |
| Kubernetes denies TokenRequest | Check the RoleBinding in the target namespace and its Gateway subject. |
| Vault login fails | Confirm the Kubernetes cluster, role, audience, service account and auth mount. Verify the Vault reviewer permissions. |
| A read returns 403 | Check the requested document against all policies for the selected role. A denied read can be the correct result. |
| Vault appears unavailable | Check DNS, network policy, seal state, certificate hostname, CA, proxy route and the root health probe. |
| The field is missing | Confirm the exact top-level string field, case and KV v2 document path. |

For an upgrade failure, inspect the revision history of both Helm releases. Restore compatible Gateway and Bridge versions with the matching storage and encryption key. Do not initialize a fresh database over an existing installation.
