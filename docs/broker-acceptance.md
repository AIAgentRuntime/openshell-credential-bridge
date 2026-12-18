# Test the cross-namespace Vault broker

Use this guide to check whether two workspaces can read their own test passwords and whether each is blocked from reading the other's. If you just need to connect an application, follow the [workspace guide](workspace-broker.md).

## Policy-only cluster test

Start with the [two-workspace checklist](policy-lab.md) for a manual check. The following sections describe the automated and integration tests.

On December 16, 2026, we used [workspace identity settings](workspace-broker.md) with two temporary namespaces on an isolated Kubernetes cluster. Both used `vault-sa` with different Vault roles and no default policy. A local gRPC client called the Bridge over its private Unix socket. The driver used real TokenRequests and a disposable Vault 1.20.1 on loopback. We used Helm-rendered configuration with temporary file paths. The test Pod combined the Vault reviewer and test workload permissions. Production should keep the reviewer separate.

Two runs returned matching synthetic values for A reading `finance/prod/payroll` and B reading `other/redis`. Both cross-reads returned `PermissionDenied`. An unknown workspace could not store either reference. This exercise did not use a live Gateway or Sandbox. The live Gateway results below cover field registration mode.

## 1. Run the local checks

From the repository root, use Go with CGO enabled, Helm 3, yq v4 and kubectl with Kustomize. These checks do not require a live Vault or a cluster.

```sh
make broker-check
make chart-check
go test -race -count=5 ./internal/tenants -run Broker
go vet -tags integration ./...
go test -race ./...
```

Each command should exit successfully. The race detector checks for unsafe concurrent access to memory.

| Check | What must happen | December 16, 2026 |
| --- | --- | --- |
| [Concurrent updates](../internal/tenants/broker_regression_test.go) | A read that finishes after an update or deletion cannot return the old value. Updating A and B together keeps their values separate. Rotating the registration token invalidates the old token. | Passed |
| [Helm chart](../scripts/test-broker-chart.sh) | Check enabled and disabled modes, invalid settings, token mounts, Kubernetes permissions and sidecars for both Deployments and StatefulSets. | 73 checks passed |

## Optional tests for field registration

The remaining tests use [registration mode](tenant-api-testing.md). Skip them when you use `tenant.workspaces`. In the current workspace setup, a cross-workspace reference can be saved and Vault denies the actual read. The registration tests below expect a denial at creation because they also check a list of registered fields.

### Prepare a disposable cluster test

Use synthetic values and test certificates only. The [live test](../tests/broker_gateway_live_test.go) creates temporary providers with random names and deletes them after each case. It needs a test operator who can call `GetProviderCredentials`. Keep this privilege away from ordinary users.

1. Pick a prefix such as `ocb-qa-example`. Create two Kubernetes namespaces named `ocb-qa-example-a` and `ocb-qa-example-b`. Add both names to the Gateway operator allowlist and register both with `CreateWorkspace`. Creating a namespace alone does not register a workspace.
2. Use the [registration values](../charts/openshell-credential-bridge/examples/broker-values.yaml) on a separate test instance. Give each namespace its own `vault-sa`, TokenRequest RoleBinding and Vault login role. Each role may read only its own test document. Use registration mode for this test.
3. Have the Vault administrator seed the two documents below. Use each workspace's registration token to PUT its own mapping with the field name `password`.

| Workspace | KV v2 API path | Test value |
| --- | --- | --- |
| A | `/v1/secret/data/ocb-qa-example-a/db` | `qa-a-synthetic` |
| B | `/v1/secret/data/ocb-qa-example-b/db` | `qa-b-synthetic` |

4. Import a platform ProviderProfile with ID `broker-qa` and category `OTHER`. Require the `api_token` credential, map it to `QA_TOKEN` and use bearer authentication with the `authorization` header.
5. Enable mutual TLS on the test Gateway so both client and server present certificates. Put the trusted test operator's `client.crt`, `client.key` and CA certificate `ca.crt` in a protected directory. Forward local port 18743 to Gateway port 8080. The server certificate must cover the host you use below.

### Run the live registration test

Replace the directory, address and prefix with your test settings. The prefix excludes the final `-a` or `-b`.

```sh
OCB_QA_GATEWAY=127.0.0.1:18743 \
OCB_QA_PREFIX=ocb-qa-example \
OCB_QA_TLS=/absolute/path/to/test-certs \
go test -race -tags integration ./tests -run '^TestLiveBrokerGateway$' -count=5 -v
```

Look for four passing cases per run. A and B must each receive the expected value. Both attempts to create a provider using the other workspace's unregistered reference must return `PermissionDenied`. **SKIP means the live check did not run.** Check that you set `OCB_QA_GATEWAY`.

### Check revocation and recovery

On December 16, 2026, all 20 live cases passed on an isolated Kubernetes cluster. We used three temporary namespaces, one for Gateway and Vault and one per workspace. Gateway `quay.io/ai-openshell/gateway:0.1.11` shared a Unix socket with the Bridge built from source. Vault 1.20.1 used TLS. Both roles had a 25-second token lifetime and maximum lifetime with the default policy disabled. After the platform seeded the data, the Bridge used only Kubernetes authentication.

For the following manual checks, keep one test provider per workspace across steps. Read each provider again after every change. The automated test deletes its own providers.

| Action | A | B |
| --- | --- | --- |
| Read both providers | A's test value | B's test value |
| Change A's password in Vault and read immediately | New value | Unchanged |
| Delete A's mapping | `PermissionDenied`, no value | Unchanged |
| Restore A's mapping | New value | Unchanged |
| Use A's registration token to map B's document in A | PUT returns 204 and provider creation succeeds. Vault denies the read. | Unchanged |
| Restore A's mapping, remove A's TokenRequest RoleBinding and wait 27 seconds | `Unauthenticated`, no value | Unchanged |
| Restore the RoleBinding and allow a retry | Recovers automatically | Unchanged |
| Try exporting credentials with a non-operator certificate | `PermissionDenied` | `PermissionDenied` |

**Always test an actual read.** A workspace can register a different path without a directory restriction. Its Vault policy must restrict which documents it can read. Removing a RoleBinding can leave an existing Vault session usable until it expires. Adjust the wait for your test token lifetime.

Remove your test providers, workspaces, temporary namespaces, cluster-wide test permissions and local test certificates after the run.

## What remains unverified

We assembled the test Pod manually and checked Helm injection separately. The Gateway service account lacked permission to list Sandbox resources, so the Sandbox watcher reported an authorization warning. This run verified retrieval through Gateway. It did not cover the enterprise proxy, production identity provider or delivery to a Sandbox process.

The next test should use an ordinary user to create a Sandbox through the enterprise setup. Have the process report only whether the synthetic value matches. Check that a cross-workspace request fails and a fresh request after deletion cannot retrieve the previous value.
