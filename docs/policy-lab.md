# Isolated Broker lab

Use the [current chart example](../charts/openshell-credential-bridge/examples/workspace-policy-values.yaml)
and [installation guide](../charts/openshell-credential-bridge/README.md).
Choose explicit test workspace namespace, service account and Vault role bindings.
No pre-existing cluster or historical registration setup is assumed compatible.

Seed a granted document with two fields and a separate denied document. Grant
the selected Vault role only the first document. Store canonical HCV references
in a test provider, then perform real reads: both sibling fields of the granted
document must be available and the denied document must return PermissionDenied.
Try an absent and a different workspace, and verify there is no default identity.
See the [acceptance matrix](broker-acceptance.md) for runtime rotation, strict
PKJWT reads, TTL/grace and revocation boundaries.

Inspect the actual mounted config and image before interpreting results. The
exact chart must render Broker bindings without read prefixes or field mappings.
Active refresh is disabled by default; enabling it requires the local companion
OpenShell inventory interface. Keep test material private and remove only the
resources owned by the isolated run.
