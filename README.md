# OpenShell Credential Bridge

Give OpenShell the **location** of a password in HashiCorp Vault. When an application needs it, OpenShell Gateway asks the Bridge (OCB) to read it using the workspace's identity.

| I want to… | Start here |
| --- | --- |
| Mount a Vault certificate or config file in a sandbox | [Staging walkthrough · choose A](docs/vault-files.md) |
| Use a mounted file as an `hcv:` credential | [Staging walkthrough · choose B](docs/vault-files.md) |
| Use a Vault field in my application | [Set one provider credential](docs/workspace-broker.md) |
| Keep running sandboxes current when Vault rotates | [Push Vault changes to provider credentials](docs/use-case-vault-inject.md) |
| Install OCB alongside OpenShell Gateway | [Follow the Helm guide](charts/openshell-credential-bridge/README.md) |
| Find out which names to put in the configuration | [Send this checklist to the Vault team](docs/enterprise-hcv-tenancy.md) |
| Fix a failed read | [Check the deployment](docs/gateway-install-verification.md) |

## What does a user enter?

Suppose the Vault team gives you a document at `/v1/secret/data/finance/prod/mysql` with a field called `password`. If your provider expects `DB_PASSWORD`, configure this credential in OpenShell.

```text
DB_PASSWORD=hcv:secret/data/finance/prod/mysql#password
```

The document path can follow your company's existing naming scheme. The workspace name never needs to appear in that path.

## What does the platform team configure?

Enable the broker and give it one identity per workspace. This is the identity section of the [Helm values file](charts/openshell-credential-bridge/examples/workspace-policy-values.yaml).

```yaml
broker:
  enabled: true
  audience: vault
tenant:
  workspaces:
    - workspace: team-a
      sa: vault-sa
      role: team-a-reader
```

Gateway sends the authenticated workspace with the request. The Bridge asks Kubernetes for a temporary token for that workspace's service account, signs in to Vault with the selected role and reads the requested document. Vault policy decides which documents the role can read. Unknown workspaces are denied.

**No separate OCB configuration file or registration request is needed from users.** Helm generates the driver configuration. Users never provide a Kubernetes token, Vault token or path list.

## What survives a restart?

- Temporary tokens and the returned Vault values stay in memory in OCB. Every provider read goes back to Vault.
- The workspace list comes from Helm. The running Bridge loads it into memory at startup.
- The default Helm installation keeps credential references on a persistent volume so existing providers work after a restart. Keep the volume and its encryption key together when planning backups.

The [architecture guide](docs/design.md) explains these boundaries. See the [documentation index](docs/README.md) for testing, optional integrations and developer guides.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE) · [Attribution](NOTICE)
