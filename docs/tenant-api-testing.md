# Do I need the tenant API?

**No, if you use `tenant.workspaces`.** The broker loads workspace identities from the deployed Helm configuration. Your provider supplies the document and field. A closed management port is expected. Use the [provider guide](workspace-broker.md) or [verify the installation](gateway-install-verification.md).

## For maintainers of registration-based installations

Some earlier installations use `broker.bindings` and a separate authenticated management listener. These installations can register exact fields at runtime. Registration credentials and Kubernetes login tokens serve different purposes. A registration token only submits configuration.

- A single-workspace update replaces its whole field list. A workspace bearer cannot grant itself a different service account or role.
- An onboarded workspace resolves its `hcv:` references under its own registered Vault identity, not the Gateway's. If that identity is unavailable, the workspace fails closed instead of inheriting another role.
- A successful registration confirms that configuration was saved. Test the actual provider read separately.
- The global admin can replace every registration and read management snapshots. Keep this interface private. Use synthetic values in tests.
- Test registration changes with [broker regression tests](broker-acceptance.md). The optional live registration test requires an isolated Gateway that supports that API.

## Moving to workspace identities

Review each role's Vault permissions first. The new setup lets the workspace request any supported field in a document the role can read. Split documents if fields need different access rules.

Start from the [workspace values example](../charts/openshell-credential-bridge/examples/workspace-policy-values.yaml). Copy the approved workspace, service account and role for each entry. Remove the old bindings and registration token settings from the active release values. Do not combine the two identity sources. Retain the existing store and encryption key. Apply both upgrades using the [Helm guide](../charts/openshell-credential-bridge/README.md#add-or-remove-a-workspace).

Saved registration rows remain in storage. The workspace-based broker ignores them at startup. Check both an allowed and a denied read after the rollout.
