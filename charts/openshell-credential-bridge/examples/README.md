# Workspace Broker examples

Choose **one** Bridge values file. Replace the Vault address, image, Secret names
and each `tenant.workspaces` entry. Helm replaces lists when merging values, so
keep every intended workspace in the final list. Only the Broker can resolve
`hcv:` references. The storage backend does not change how Vault access works.

| Goal | Bridge values | Additional input |
| --- | --- | --- |
| Start with one workspace | [workspace-policy-values.yaml](workspace-policy-values.yaml) | [Installation steps](../README.md) |
| Grant separate Vault roles to two workspaces | [broker-values.yaml](broker-values.yaml) | Apply [broker-rbac.yaml](broker-rbac.yaml) separately in each workspace namespace |
| Use a private Vault CA and SQLite | [bridge-values.yaml](bridge-values.yaml) | CA ConfigMap in the Gateway namespace |
| Connect to Vault Enterprise | [enterprise-kubernetes-values.yaml](enterprise-kubernetes-values.yaml) | Vault namespace and Kubernetes auth mount |
| Enable ordinary HCV background checks | [hcv-refresh-values.yaml](hcv-refresh-values.yaml) | [HCV Profile](hcv-refresh-profile.yaml) and local Gateway client mTLS |
| Exchange a private-key JWT | [privatejwt-values.yaml](privatejwt-values.yaml) | [JWT Profile](privatejwt-profile.yaml), Gateway client mTLS and CredentialRuntime |
| Use PostgreSQL | [postgres-values.yaml](postgres-values.yaml) or [two workspaces](workspace-identities-values.yaml) | Existing DSN Secret and a dedicated initialized database |

For every workspace, grant the Gateway service account permission to request
tokens for the named account only. Vault ACLs authorize entire KV documents.
Keep fields with different permissions in separate documents.

Apply [openshell-values.yaml](openshell-values.yaml) to the **Gateway** release.
Profile files are OpenShell inputs. Set stable placeholders before starting
sandbox processes that need [live refresh](../../../docs/refresh.md).
