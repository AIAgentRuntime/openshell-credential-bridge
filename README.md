# OpenShell Credential Bridge

OpenShell Credential Bridge reads HashiCorp Vault KV v2 fields for OpenShell
Gateway. **The workspace Broker is the only way to read an `hcv:` reference.**
This includes signing keys for `private_key_jwt`. The Bridge rejects unknown
workspaces and never falls back to a shared role or a mounted secret file.

| Task | Guide |
| --- | --- |
| Use a Vault field in an application | [Configure a Provider](docs/workspace-broker.md) |
| Install the Broker or upgrade an existing deployment | [Helm installation](charts/openshell-credential-bridge/README.md) · [Migration](#migrate-to-broker-only-hcv) |
| Set up a service account and Vault policy | [Vault checklist](docs/enterprise-hcv-tenancy.md) |
| Verify allowed and denied reads | [Installation checks](docs/gateway-install-verification.md) · [Isolated lab](docs/policy-lab.md) |

## Configure a workspace

Start with the [Helm starter file](charts/openshell-credential-bridge/examples/workspace-policy-values.yaml).
This excerpt shows the Vault connection and workspace identity.

```yaml
vault:
  address: https://vault.example.com:8200
  auth:
    mount: kubernetes
broker:
  enabled: true
  audience: vault
  requestTTL: 0s
  checkInterval: 0s
tenant:
  workspaces:
    - workspace: t-00000-os-1-rt
      sa: vault-sa
      role: runtime-one-reader
```

The workspace name must match the Kubernetes namespace. Grant the Gateway Pod's
service account [TokenRequest permission](charts/openshell-credential-bridge/README.md#3-grant-access-to-one-service-account)
for the named account in that namespace. The Bridge requests a short-lived token
for `vault-sa` and signs in to Vault as `runtime-one-reader`. Only
`tenant.workspaces` defines these identities. The Bridge loads the list at startup.

## Use a Vault field

Set the Provider credential in the selected OpenShell workspace.

```text
DB_PASSWORD=hcv:secret/data/finance/prod/mysql#password
```

This selects the top-level `password` field at `/v1/secret/data/finance/prod/mysql`.
The path does not need to contain the workspace name. Saving the reference
checks its syntax and workspace. Vault authorizes the read when Gateway asks
the Bridge to resolve the handle.

**Vault policy grants access to the whole document**, including sibling fields.
Put fields with different access requirements in separate documents. Selectors
and [transforms](docs/workspace-broker.md#optional-field-transforms) only choose
and format the returned data.

## Refresh and official OpenShell compatibility

The Bridge uses the official OpenShell v0.1.11 APIs. Both ordinary HCV settings
default to `0s` and work independently.

| Setting | Default behavior | Positive duration |
| --- | --- | --- |
| `broker.requestTTL` | Read Vault on every Resolve | Cache fields per workspace for up to 24h from the successful fetch. Hits never extend the deadline. Expired reads fail closed. |
| `broker.checkInterval` | No background notifications | Set an interval from `1s` to `24h` to check observed sources for one local Gateway/Bridge pair. Requires Gateway client mTLS and eligible Profile credentials. |

For background refresh, enable `stable_placeholder: true` on static Profile
credentials **before starting the sandbox process**. Relaunch existing processes
to adopt the setting. Gateway acceptance alone cannot confirm application.
See the [refresh examples](charts/openshell-credential-bridge/examples/README.md)
and [delivery limits](docs/refresh.md).

Private-key JWT uses the Profile's `credentials[].refresh.refresh_before`
(default `60s`). Each due exchange reads the signing key fresh through the
workspace Broker, even with a positive request TTL.

## Migrate to Broker-only HCV

1. Start from current [Helm values](charts/openshell-credential-bridge/examples/workspace-policy-values.yaml).
   Replace static roles, mounted-file readers, path prefixes, field mappings and
   `broker.bindings` with explicit workspace entries, TokenRequest RBAC and Vault
   policies. Move file-only sources to Vault KV v2 before switching.
2. Remove `tenant.mappings`, `tenant.admin`, registration tokens, the `ocbctl` workflow and VaultInject setup. Replace
   `activeHCV` with the [optional refresh configuration](docs/refresh.md).
   Remove `broker.staleIfError`, `privateKeyJWT.providerPollInterval` and the
   Profile's `source_poll_interval`. Old settings are rejected.
3. Preserve the existing store and its encryption key. Upgrade both the Bridge
   configuration and Gateway Pod using the [Helm guide](charts/openshell-credential-bridge/README.md).
   Test a permitted and a denied read before switching applications.

SQLite and PostgreSQL store encrypted reference records. The Bridge keeps Vault
values and temporary tokens in memory. `storage.allowManaged` independently
permits encrypted storage of non-HCV credentials. Disabling the Broker disables
all HCV access, including signing-key reads.

[Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [License](LICENSE) · [Attribution](NOTICE)
