# Raw Kubernetes examples

For the workspace broker, use the [Helm guide](../charts/openshell-credential-bridge/README.md). Helm generates the Bridge configuration, prepares the store and injects the sidecar. You can skip this directory.

Every `hcv:` reference requires a workspace Broker identity. These files illustrate a Broker-only deployment for operators who maintain their own manifests. They are individual examples. Applying the entire directory will not create a working Gateway.

- [Gateway TOML](gateway.toml) shows the credential driver name and socket.
- [Broker configuration](config.yaml) requires explicit workspace namespace/SA/role bindings. The Gateway caller needs narrow TokenRequest permissions; it is not a Vault-login identity.
- [Initialization Job](init-storage-job.yaml) illustrates the one-time storage step.
- [Sidecar patch](sidecar-patch.yaml) shows how the two containers share a socket.

## Verify a custom manifest

1. Match the OpenShell workspace to a Kubernetes namespace. Use the
   [TokenRequest RBAC example](../charts/openshell-credential-bridge/examples/broker-rbac.yaml)
   for the exact workspace service account. The projected Gateway token calls
   Kubernetes. The requested workspace token authenticates to Vault.
2. For a new store, run the Job with `--init-storage` before starting the
   sidecar. Use the same PVC and 32-byte encryption key for both. Ensure the
   non-root driver can read the key through the Pod group.
3. Keep the socket setup container and mount its private subdirectory into
   both containers. Probe the socket, then verify a permitted and a denied
   document through Gateway using the [checklist](../docs/gateway-install-verification.md).
