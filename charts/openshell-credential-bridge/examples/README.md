# Which example should I use?

For **mounted files**, follow the [staging guide](../../../docs/vault-files.md). It explains where to apply the SecretProviderClass and which values belong to the Bridge.

For a new **workspace broker**, follow the [Helm guide](../README.md). It uses three files.

| File | What to do |
| --- | --- |
| [workspace-policy-values.yaml](workspace-policy-values.yaml) | Copy to `broker.yaml`. Edit your image, Gateway, Vault and workspace identities here. |
| [broker-rbac.yaml](broker-rbac.yaml) | Generate one permission file per workspace from this template using step 3. |
| [openshell-values.yaml](openshell-values.yaml) | Pass this overlay to the Gateway release in step 5. |

The other files illustrate [alternative integrations](../../../docs/advanced.md). In particular, `broker-values.yaml` is for field registration, and `tenant-mappings-values.yaml` is an older static deployment. Do not combine all examples in a Helm command.
