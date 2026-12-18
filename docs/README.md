# OpenShell Credential Bridge guides

Start with what the application needs. Choose one installation path.

| I need… | Start here | What to expect |
| --- | --- | --- |
| A file the agent can open | [Mount a Vault file · route A](vault-files.md) | A read-only path in the sandbox |
| A provider credential backed by a file | [Mount a Vault file · route B](vault-files.md) | CSI mounts a file in OCB. Gateway requests its text. |
| Vault access with a different identity per workspace | [Install the workspace broker](../charts/openshell-credential-bridge/README.md) | OCB calls Vault using the workspace account |
| A credential on an existing installation | [Create an `hcv:` reference](workspace-broker.md) | Plain fields, Base64 and Go template examples |

## Staging walkthrough

1. [Install or check CSI and test a single field](vault-files.md).
2. Continue with [A. Sandbox file](sandbox-files.md) **or** [B. Gateway credential](gateway-files.md).
3. Verify rotation, then [adapt the example for a certificate or agent configuration](vault-file-formats.md).
4. Follow the cleanup steps in your chosen guide.

## Workspace broker

- [What to request from the Vault team](enterprise-hcv-tenancy.md)
- [Check the Gateway and troubleshoot failed reads](gateway-install-verification.md)
- [Verify isolation between two workspaces](policy-lab.md)
- [Architecture](design.md) · [Identity lifecycle](identity-manager-design.md) · [Acceptance tests](broker-acceptance.md)

## Optional integrations and development

- [Vault Agent files, static roles, storage and token exchange](advanced.md)
- [Field registration](tenant-api-testing.md) and [ocbctl](ocbctl.md) for installations with the optional management API
- [Provider refresh in a disposable environment](use-case-vault-inject.md) for pushing changes into Gateway
- [Contributing](../CONTRIBUTING.md) · [Security](../SECURITY.md) · [Releases](releasing.md) · [Changelog](../CHANGELOG.md)
