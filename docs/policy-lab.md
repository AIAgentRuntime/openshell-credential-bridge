# Check two workspaces against Vault

Use this checklist after the [workspace broker installation](../charts/openshell-credential-bridge/README.md). For a mounted file, follow [the CSI walkthrough](vault-files.md) instead.

## Prepare two synthetic documents

Ask the Vault team to give each role read access only to its own document. Use different test strings. Confirm both documents exist before testing a denial.

| Workspace | Service account in that namespace | Vault role | Example provider reference |
| --- | --- | --- | --- |
| `team-a` | `vault-sa` | `team-a-reader` | `hcv:secret/data/finance/payroll#password` |
| `team-b` | `vault-sa` | `team-b-reader` | `hcv:secret/data/operations/redis#password` |

Add both identities to `tenant.workspaces`. Grant the Gateway permission to request a short-lived token for each named account in its own namespace. Complete the [installation checks](gateway-install-verification.md).

## Verify actual reads

In each workspace, create two temporary providers with the [provider guide](workspace-broker.md), one per reference above. Use a fresh authenticated request for each case. An authorized operator can also adapt the [Gateway read check](gateway-files.md#8-verify-a-provider-read-through-gateway) with the correct provider name, key, workspace and expected test string.

| Request from | Payroll | Redis |
| --- | --- | --- |
| `team-a` | A's exact test string | Permission denied |
| `team-b` | Permission denied | B's exact test string |

A saved reference only proves that the format and workspace passed validation. Vault makes the policy decision at read time. If either cross-read returns data, stop and review Vault policies and role bindings. A missing document or failed login does not prove isolation.

Have the Vault owner rotate A's test field. Repeat all four reads. Only A's allowed value should change. If a restart is approved, repeat the reads after restarting Gateway without recreating providers. Remove only the temporary providers and have the Vault owner retire the test data.
