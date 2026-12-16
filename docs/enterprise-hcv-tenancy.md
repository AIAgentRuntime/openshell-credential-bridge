# Request read-only access to Vault

The platform team does this once for each workspace. The Bridge can run with read-only access to the approved documents. A Vault administrator must first enable Kubernetes authentication and create the roles and policies.

## Send this request to your Vault team

Copy this table and replace the sample names. Ask for a synthetic test document before using business data.

| Question | Example answer |
| --- | --- |
| Which Kubernetes cluster does Vault trust? | The cluster running the Gateway |
| What is the OpenShell workspace and target Kubernetes namespace? | `t-00000-os-1-rt` |
| Which Kubernetes service account in that namespace may sign in? | `vault-sa` |
| Which Vault Kubernetes login role trusts that account? | `runtime-one-reader` |
| Which audience should the temporary Kubernetes token use? | `vault` |
| What is the Vault base URL, including any proxy path? | `https://vault.example.com:8200` |
| What is the Kubernetes auth mount? | `kubernetes` |
| Do we need a Vault Enterprise namespace or a private CA certificate? | Ask for the namespace and public CA bundle if required |
| Which test document and field should the role be able to read? | `/v1/secret/data/finance/prod/mysql`, field `password` |
| Which synthetic document must this role be denied? | `/v1/secret/data/other/redis` |

The **Gateway service account** runs the Pod. The **workspace service account** is the identity Vault trusts. The Kubernetes RoleBinding lets the first request a short-lived token for the second. The Vault login role is a separate object managed by the Vault team.

## Read a Vault path

The [Vault KV v2 read API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2) uses `/v1/<mount>/data/<document>`. In the first example, `secret` is where the Vault administrator enabled KV v2. The document name is `finance/prod/mysql`. Vault uses `data` for this operation. The field name is inside the document.

For `/v1/global/kv/data/tenant-1/secret/svc.admin.x`, confirm whether `global/kv` is the entire mount. In an enterprise installation, `global` could instead be a Vault namespace or a proxy route. Confirm the relative API path before building the reference. Avoid including the same namespace or proxy path twice.

## What the Vault team sets up

1. Configure Kubernetes authentication for the correct cluster and token reviewer.
2. Bind each login role to its exact Kubernetes namespace, service account and audience.
3. Grant only the required document reads. For the first example, the Vault policy can be as narrow as this.

```hcl
path "secret/data/finance/prod/mysql" {
  capabilities = ["read"]
}
```

4. Check that other attached policies do not add access to the second test document. Vault policies apply to a whole document. Put fields with different access requirements in separate documents.
5. Confirm that the proxy permits Kubernetes login, KV v2 reads and the root `/v1/sys/health` probe. A persistent failure of the health probe can block reads even if the document policy is correct.

The platform team can now [install the broker](../charts/openshell-credential-bridge/README.md). Use separate Bridge installations when workspaces require different Vault servers, auth mounts, enterprise namespaces or trust roots.
