# Changelog

Notable changes are recorded here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/). `VERSION` is the source version,
not an announcement of a published release.

## [Unreleased]

### Added

- Provider credentials support restricted Go template pipelines for decoding, formatting and serializing text with [field transforms](docs/workspace-broker.md). Plain fields keep their original values.

- `ocbctl`, a standard-library-only CLI for the optional tenant mapping management API, shipped as `/ocbctl` in the runtime image so tenant configuration can be managed inside the container without curl. See the [ocbctl guide](docs/ocbctl.md).

- Workspace-based Vault broker with delegated Kubernetes login, read-only document access and a [Helm setup guide](charts/openshell-credential-bridge/README.md). In this mode Vault policy controls document access and the management listener stays disabled.

- Optional `vaultInject` flow: tenant mapping entries can list Gateway provider credentials to refresh when the mapped Vault value changes; Bridge re-submits the entry's `hcv:` reference through the Gateway provider API over client mTLS and retries failed pushes on the next rotation. See the [vault inject walkthrough](docs/use-case-vault-inject.md).

- Per-credential `insecure_skip_verify` annotation for private_key_jwt token-endpoint HTTP clients only. Default `false`; invalid booleans are rejected. Gateway mTLS and Vault TLS are unchanged.
- Optional mounted-file credential Reader with CSI and Vault Agent examples, preserving the existing `hcv:` reference contract.
- Optional PostgreSQL ObjectStore backend with explicit initialization and Secret-file DSN configuration; SQLite remains the default and no data migration is performed.
- Gateway-discovered `private_key_jwt` profiles with explicit Vault or mounted-file private-key sources, owner-bound in-memory token registration, RS256 exchange, stable hcv credential bindings, CAS generation publication, random non-secret delivery generations, no-receipt pending retry, and secret-safe lifecycle telemetry.

### Fixed

- Refresh configuration is reduced to ordinary `broker.requestTTL`, reserved `broker.checkInterval` (`0s` or omission only on official OpenShell v0.1.11), and native PKJWT `refresh_before` (default `60s`). Expired HCV read failures never serve stale values. Warm PKJWT tokens skip signing-key reads; deadline-driven exchange and publication retries no longer wait for provider discovery. Retired stale/enable/source/provider polling settings are rejected. Protocol sources and generated clients now use official v0.1.11 without a custom inventory RPC; unavailable ordinary HCV background checks are rejected explicitly.
- Bridge no longer blocks Unix-socket startup on a live Gateway control-plane connection. After valid local config and TLS files load, the credential-driver UDS and probes become ready while Gateway dial/discovery retries in the background with bounded backoff.
- private_key_jwt control-plane ListProviders failures record the existing `error` metric outcome and keep detailed gRPC categories in sanitized logs, so Unavailable and authorization failures still increment the reconcile error counter.

### Changed

- private_key_jwt lifecycle logs now expose redacted controller/profile/source, token-exchange, refresh, memory-resolution, and Gateway generation-publication outcomes at operational levels. HTTP failures retain only TLS/timeout/network/status/invalid-response categories and status codes; Gateway acceptance is explicitly not Supervisor application. PEMs, tokens, JWTs, Bearer values, complete references, forms, URLs with query/userinfo, and upstream bodies remain excluded.
- Gateway client mTLS loads certificates with `tls.LoadX509KeyPair` and `x509.CertPool.AppendCertsFromPEM`. Bridge no longer applies local OU, CN, EKU, file-permission, or size admission checks. Server CA/SAN verification, TLS 1.2, handshake cert reload, sanitized errors, and no Authorization header remain. Gateway still decides whether a reused `openshell-client-tls` identity is authorized.
- private_key_jwt is enabled with `privateKeyJWT.enabled` and reads refresh contracts from ProviderProfile annotations (`kind=private_jwt_refresh`). Deployment no longer enumerates `profiles[]`.

### Security

- `private_key_jwt` never sends raw access tokens to Gateway or `StoreCredential`; source-change fingerprints are internal only, delivery generations are random and value-independent, and minted tokens remain in the owner/profile-bound process-memory registry. `storage.allowManaged` remains an independent legacy-storage setting; privatejwt does not require Vault write permissions or modify KV history.

## [0.3.3]

### Fixed

- Omit the Vault namespace from global health probes while retaining it for authentication and KV reads.

## [0.3.1]

### Added

- Configurable log levels through `server.logLevel`, `--log-level`, and Helm `driver.logLevel`.
- Safe Vault failure diagnostics with operation, HTTP status, reason and retry delay; request-level logs are debug-only and never include credentials or response bodies.

## [0.3.0]

### Added

- Exact-path allowlist entries: a path without a trailing slash permits only that secret, not similarly named paths or descendants.
- Empty or `"*"` allowlist prefixes permit all logical paths on the specified Vault mount, without bypassing mount boundaries or Vault ACLs.

### Fixed

- Multi-segment Vault mounts in reference parsing and allowlist configuration, including `hcv:12345/global/app/kv/data/key#key`.

## [0.2.0]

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
