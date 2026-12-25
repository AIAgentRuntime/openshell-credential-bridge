# Changelog

Notable changes are recorded here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/). `VERSION` is the source version,
not an announcement of a published release.

## [Unreleased]

### Added

- Provider credentials support restricted Go template pipelines for decoding, formatting and serializing text with [field transforms](docs/workspace-broker.md). Plain fields keep their original values.

- Workspace Broker authentication with delegated Kubernetes TokenRequest and [Helm installation instructions](charts/openshell-credential-bridge/README.md).
- Optional background checks for observed HCV credentials on one local Gateway/Bridge pair. Set `broker.checkInterval` to `1s`–`24h` with Gateway client mTLS and native stable placeholders. The default `0s` disables checks. See [refresh and delivery](docs/refresh.md).
- Per-credential `insecure_skip_verify` annotation for private_key_jwt token-endpoint HTTP clients only. Default `false`; invalid booleans are rejected. Gateway mTLS and Vault TLS are unchanged.
- Optional PostgreSQL ObjectStore backend with explicit initialization and Secret-file DSN configuration; SQLite remains the default and no data migration is performed.
- Gateway-discovered `private_key_jwt` profiles with Broker-backed Vault signing keys, owner-bound in-memory token registration, RS256 exchange, stable hcv credential bindings, CAS generation publication, random non-secret delivery generations, no-receipt pending retry, and secret-safe lifecycle telemetry.

### Fixed

- Retiring a replaced handle preserves automatic refresh for its observed replacement, even when the older Resolve finishes last.
- Unrelated workspace writes no longer trigger storage rechecks or suppress successful HCV observations. Removing a credential key from a Provider retires its old observation before the next check, so a missing source cannot block the remaining keys.
- Helm rejects invalid `broker.requestTTL` values before deployment. A positive TTL can be shorter than one second and cannot exceed 24 hours. Expired reads never return stale values.
- Valid private-key JWT tokens outside their refresh window skip signing-key reads. Due exchanges read the current key fresh. Token deadlines and publication retries run independently of Provider discovery.
- Bridge no longer blocks Unix-socket startup on a live Gateway control-plane connection. After valid local config and TLS files load, the credential-driver UDS and probes become ready while Gateway dial/discovery retries in the background with bounded backoff.
- private_key_jwt control-plane ListProviders failures record the existing `error` metric outcome and keep detailed gRPC categories in sanitized logs, so Unavailable and authorization failures still increment the reconcile error counter.

### Changed

- **Breaking for HCV.** All Vault reads require an explicit `tenant.workspaces` entry and a workspace Vault role. Vault ACLs cover entire KV documents. Follow the [migration guide](README.md#migrate-to-broker-only-hcv) before upgrading.
- Removed static and file-based HCV readers, field mappings, the management API and `ocbctl`, and VaultInject. The runtime rejects retired configuration keys.
- The Bridge uses the official OpenShell v0.1.11 protocol without a custom inventory RPC.
- private_key_jwt lifecycle logs now expose redacted controller/profile/source, token-exchange, refresh, memory-resolution, and Gateway generation-publication outcomes at operational levels. HTTP failures retain only TLS/timeout/network/status/invalid-response categories and status codes; Gateway acceptance is explicitly not Supervisor application. PEMs, tokens, JWTs, Bearer values, complete references, forms, URLs with query/userinfo, and upstream bodies remain excluded.
- Gateway client mTLS loads certificates with `tls.LoadX509KeyPair` and `x509.CertPool.AppendCertsFromPEM`. Bridge no longer applies local OU, CN, EKU, file-permission, or size admission checks. Server CA/SAN verification, TLS 1.2, handshake cert reload, sanitized errors, and no Authorization header remain. Gateway still decides whether a reused `openshell-client-tls` identity is authorized.
- private_key_jwt is enabled with `privateKeyJWT.enabled` and reads refresh contracts from ProviderProfile annotations (`kind=private_jwt_refresh`). Deployment no longer enumerates `profiles[]`.

### Security

- The Bridge returns private-key JWT access tokens through owner-checked `ResolveCredentials`. Gateway metadata updates contain only expiry and a random delivery generation. The Bridge keeps tokens in process memory and never writes them to Vault or the credential store.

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
