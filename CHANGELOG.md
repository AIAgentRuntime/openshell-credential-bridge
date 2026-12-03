# Changelog

Notable changes are recorded here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/). `VERSION` is the source version,
not an announcement of a published release.

## [Unreleased]

### Added

- OpenShell Credential Bridge for OpenShell v0.1.11: read-only Vault KV v2 references and opt-in encrypted SQLite storage for Gateway-managed credentials.
- Vault references use the KV v2 data path: `hcv:<mount>/data/<logical-path>#<key>`.
- Tenant mount/prefix allowlists, opaque owner-bound handles, and explicit offline SQLite bootstrap with `--init-storage`.
- Native Gateway sidecar with protocol startup probes and separate Vault and Gateway API token mounts.
- Helm chart and raw Kubernetes templates for a tenant PVC and KEK Secret. The chart can create the PVC with a configurable StorageClass, size and access modes, or use an existing claim.
- Signed `linux/amd64` and `linux/arm64` image releases to `docker.io/joe4hu/openshell-credential-bridge`.

### Changed

- Vault values are cached only until their TTL, with no background secret polling, event watching, or stale fallback.
- The Bridge uses its own driver identity and database. Deploy against a fresh Gateway credential store; existing handles are not imported.
