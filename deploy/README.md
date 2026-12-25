# Raw Kubernetes examples

For the workspace broker, use the [Helm guide](../charts/openshell-credential-bridge/README.md). Helm generates the Bridge configuration, prepares the store and injects the sidecar. You can skip this directory.

These files illustrate a Broker-only deployment for operators who maintain their own manifests. They are individual examples. Applying the entire directory will not create a working Gateway.

- [Gateway TOML](gateway.toml) shows the credential driver name and socket.
- [Broker configuration](config.yaml) requires explicit workspace namespace/SA/role bindings. The Gateway caller needs narrow TokenRequest permissions; it is not a Vault-login identity.
- [Initialization Job](init-storage-job.yaml) illustrates the one-time storage step.
- [Sidecar patch](sidecar-patch.yaml) shows how the two containers share a socket.
