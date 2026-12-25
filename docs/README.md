# Documentation

New here? Start with the [one-minute overview](../README.md). These guides use OpenShell Gateway 0.1.11 and Vault KV v2. The main setup uses explicit `tenant.workspaces`; only the selected workspace Vault role authorizes HCV documents.

| Task | Guide |
| --- | --- |
| Try two workspaces on an existing cluster | [Local lab on 190](policy-lab.md) |
| Convert a Vault path into a provider credential | [Application guide](workspace-broker.md) |
| Request read access from the Vault team | [Platform checklist](enterprise-hcv-tenancy.md) |
| Install the sidecar or add a workspace | [Helm installation](../charts/openshell-credential-bridge/README.md) |
| Diagnose a failed installation or read | [Verification and troubleshooting](gateway-install-verification.md) |
| Understand the data flow and storage | [Architecture](design.md) |
| Understand login, rotation and revocation | [Workspace identities](identity-manager-design.md) |
| Test permitted and denied reads | [Acceptance tests](broker-acceptance.md) |

## Other deployments and development

These topics are independent of the first installation.

- [Other credential sources and storage options](advanced.md) covers encrypted storage, PostgreSQL and Broker-backed token exchange.
- [Contributing](../CONTRIBUTING.md), [security reporting](../SECURITY.md), [release process](releasing.md) and [version history](../CHANGELOG.md).
