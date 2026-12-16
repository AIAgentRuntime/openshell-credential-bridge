# Raw Kubernetes examples

For the workspace broker, use the [Helm guide](../charts/openshell-credential-bridge/README.md). Helm generates the Bridge configuration, prepares the store and injects the sidecar. You can skip this directory.

These files illustrate an older static deployment for operators who maintain their own manifests. They are individual examples. Applying the entire directory will not create a working Gateway.

- [Gateway TOML](gateway.toml) shows the credential driver name and socket.
- [Static driver configuration](config.yaml) assumes the Gateway's own Kubernetes identity.
- [Initialization Job](init-storage-job.yaml) illustrates the one-time storage step.
- [Sidecar patch](sidecar-patch.yaml) shows how the two containers share a socket.
