# Try the workspace broker on the local cluster

This lab is already installed. You can check access without creating a provider, changing a policy or printing a password. The lab uses synthetic data and an isolated Gateway. It is separate from the existing `t-00000-os-gw` installation.

## Verified installation

On December 16, 2026, the lab passed all four reads through OpenShell Gateway 0.1.11 over mutual TLS. Both cross-reads produced a Vault HTTP 403 and a Gateway `PermissionDenied`. We restarted the Gateway Deployment, including its Bridge sidecar, and repeated the checks successfully without creating new providers.

| Component | Installed version or location |
| --- | --- |
| Cluster | Two Linux nodes. The lab volumes and image are on `vm02` at `192.168.5.222` |
| Bridge | `192.168.5.221:5000/credential-bridge-go:policy-315efc4f` built on 190 with Go 1.26.11 and CGO for Linux amd64 |
| Running image digest | `sha256:62c6e33b357202050e8e75dc83bb30f31fa1349d365d7e4c9955bff22e1a9d0e` |
| Gateway | `gateway.ocb-policy-lab.svc:8080` with a dedicated lab CA and operator certificate |
| Vault | `https://vault.ocb-policy-vault.svc:8200` with Kubernetes authentication and KV v2 |
| Helm release | `bridge` in `ocb-policy-lab`. The Gateway Deployment is applied separately from the rendered manifest. |

The client certificate expires on June 14, 2027 UTC. The Gateway trusts the dedicated lab operator for credential retrieval. Never share this certificate or private key with workspace users.

## Run the check

From a computer on the lab network, sign in to the build host.

```sh
ssh root@192.168.5.190
```

Run the following commands on that host.

```sh
cd /root/ocb-policy-lab-20261216
kubectl config current-context
kubectl -n ocb-policy-lab get pods,pvc
kubectl -n ocb-policy-vault get pods,pvc
./lab/check.sh
```

The expected context on this host is `k8s-vm01`. The Gateway Pod should report `2/2`. It contains OpenShell Gateway and the Bridge. The Vault Pod should report `1/1`. A completed storage setup Job is normal.

The script opens a local connection to the Gateway on port 18743, uses a dedicated operator certificate and closes the connection on exit. It compares the returned field with a known test value in memory.

```text
PASS lab-a-to-a OK
PASS lab-a-to-b PermissionDenied
PASS lab-b-to-a PermissionDenied
PASS lab-b-to-b OK
```

**Two denials are expected.** The first letter is the workspace that makes the request. The second selects the test document. If either cross-read succeeds, stop using the lab and check the two Vault policies.

## Follow one request

| Gateway workspace and Kubernetes namespace | Service account | Vault login role | Provider reference for an allowed read |
| --- | --- | --- | --- |
| `ocb-policy-a` | `vault-sa` | `runtime-one-reader` | `hcv:secret/data/finance/prod/payroll#password` |
| `ocb-policy-b` | `vault-sa` | `runtime-two-reader` | `hcv:secret/data/other/redis#password` |

1. The operator test client selects workspace A and asks Gateway for the provider credential `QA_TOKEN`.
2. Gateway passes the workspace and credential handle to the Bridge over a Unix socket in the same Pod.
3. The Bridge selects A's binding. To sign in, it asks Kubernetes for a short-lived token for `ocb-policy-a/vault-sa` and presents it to Vault with `runtime-one-reader`.
4. Vault allows the payroll document. The Bridge returns its `password` field. The provider in A that references B's Redis document can be saved, but reading it fails.

The directory names do not encode tenant identity. Both accounts have the same name in different namespaces. Neither workspace submits a JWT or a mapping. The management API is disabled. Vault permissions cover whole documents, so keep fields with different access requirements in separate documents.

## Inspect the running configuration

```sh
cd /root/ocb-policy-lab-20261216
cat lab/values.yaml
kubectl -n ocb-policy-lab get configmap policy-bridge-config \
  -o jsonpath='{.data.credential-bridge\.yaml}'
kubectl -n ocb-policy-lab get pods -l app=policy-gateway \
  -o jsonpath='{range .items[*].status.initContainerStatuses[*]}{.name}{" "}{.imageID}{"\n"}{end}'
```

Look for `policyOnly: true` and both entries under `broker.bindings`. The Helm chart translates `tenant.workspaces` into those entries. No path prefix list is needed.

Use this check to see which service account the Gateway can request a token for. Repeat with `ocb-policy-b`. The expected answers are `yes` for `vault-sa` and `no` for `default`.

```sh
subject=system:serviceaccount:ocb-policy-lab:gateway
kubectl auth can-i create serviceaccounts/vault-sa --subresource=token -n ocb-policy-a --as="$subject"
kubectl auth can-i create serviceaccounts/default --subresource=token -n ocb-policy-a --as="$subject"
```

## What permissions does this lab grant?

The Gateway account can list and watch namespace metadata to discover workspaces. Its selector matches `ocb.example.com/policy-lab=true`. The named TokenRequest grants are separate and limited to the two target accounts. Vault uses its own reviewer account to submit TokenReviews. The Bridge receives no Vault administrator token.

The Gateway log can show a warning about listing Sandbox resources. The lab grants no cluster-wide Sandbox access. A warning about listing **namespaces** is a different problem. Check the `ocb-policy-lab-discovery` binding if workspace selection fails.

## What stays on the host

All paths below are relative to `/root/ocb-policy-lab-20261216` on 190.

| Path | Use |
| --- | --- |
| `src.tgz`, `src/` | Source snapshot used for the lab, including uncommitted changes |
| `build-policy-315efc4f/` | Build files, compiled executable, saved Docker image, publication log and digest |
| `SHA256SUMS` | Run `sha256sum --check SHA256SUMS` from the lab root to verify the source archive, executable and test client source |
| `lab/discovery.yaml` | Gateway namespace discovery permissions |
| `lab/verified.txt` | Output from the retained test client |
| `lab/values.yaml` | Bridge Helm values, workspace identities and Vault address |
| `lab/gateway.toml`, `lab/gw.yaml`, `lab/rendered.yaml` | Gateway settings, base workload and workload after sidecar injection |
| `lab/ocb-policy-a.yaml`, `lab/ocb-policy-b.yaml` | Namespace-specific Kubernetes permissions |
| `lab/check.go`, `lab/check.sh` | Test client source and read-only check command |
| `vault-lab/manifests/` | Vault storage, TLS listener and reviewer permissions |

The lab uses persistent volumes for Gateway, Bridge and Vault. The original build snapshot stays in `src/`. Use the English documentation and examples at the lab root for current instructions. The credentials under `lab/certs/` and Vault recovery material under `vault-lab/` are for this lab only. Keep them on the protected host. Never copy them into a Git repository or attach them to a support request.

## If the check fails

- **Port 18743 is busy.** Close your previous lab port forward before retrying.
- **Vault restarted.** Check its seal status. A running Pod can still be sealed. If it is sealed, use the recovery script on 190 and repeat the check.

```sh
cd /root/ocb-policy-lab-20261216
./lab/recover.sh
./lab/check.sh
```

- **ImagePullBackOff after a worker cache cleanup.** The registry serves HTTP. The lab preloaded the exact digest on `vm02` and kept `IfNotPresent`. From 190, restore the verified image only if the node no longer has the tag. The following commands leave cluster-wide registry settings unchanged.

```sh
ssh root@192.168.5.222 'set -e
repo=192.168.5.221:5000/credential-bridge-go
digest=sha256:62c6e33b357202050e8e75dc83bb30f31fa1349d365d7e4c9955bff22e1a9d0e
ctr -n k8s.io images pull --plain-http "$repo@$digest"
ctr -n k8s.io images tag "$repo@$digest" "$repo:policy-315efc4f"'
```

- **Both allowed reads fail.** Check that the Kubernetes role bindings still exist, the Vault login audience is `vault`, the Vault server certificate covers the service name and the Vault roles trust the correct namespaces.
- **The test certificate expired.** Check its dates with `openssl x509 -in lab/certs/client.crt -noout -dates` from the lab root. Renew the lab client certificate before retrying.

Do not rerun the bootstrap scripts during normal checks. They create new credentials and storage. This is a single-node Vault lab with a single unseal share. Production requires its own recovery process. The operator test covers Gateway credential retrieval. End-user sign-in, the enterprise proxy and delivery inside a Sandbox are separate checks.

For your own installation, follow the [workspace setup guide](workspace-broker.md).
