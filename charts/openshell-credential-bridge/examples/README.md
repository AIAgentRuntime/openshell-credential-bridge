# Broker-only examples

Use [workspace-policy-values.yaml](workspace-policy-values.yaml) or
[broker-values.yaml](broker-values.yaml) as the explicit workspace identity
configuration. Replace each namespace, service account and Vault role; Vault
ACLs grant entire KV documents including sibling fields.

[broker-rbac.yaml](broker-rbac.yaml) is the narrow TokenRequest permission template.
[openshell-values.yaml](openshell-values.yaml) is a separate Gateway overlay.
[privatejwt-values.yaml](privatejwt-values.yaml) enables Broker-backed token
exchange; [privatejwt-profile.yaml](privatejwt-profile.yaml) contains only public
profile metadata and locators. The Postgres example changes storage independently.
Do not combine unrelated example files. The [Helm guide](../README.md) describes
installation and the official-API observation limits. `hcv-refresh-values.yaml`
and `hcv-refresh-profile.yaml` illustrate optional single-pair checks with native
stable placeholders; enable the Profile setting before process startup.
