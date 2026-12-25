# Build and optional integrations

For the standard workspace broker, you only need the [Helm installation guide](../charts/openshell-credential-bridge/README.md) and a compatible image. The other options here are for teams with different requirements.

## Build a Bridge image

Use a clean Git checkout. Never use the retained lab directory as a Docker build context because it contains private keys. Choose a registry your cluster can reach. Use a new tag for each build. The following example targets Linux AMD64 workers. Replace the registry and tag with your own before running it.

```bash
REPO=registry.example.com/platform/openshell-credential-bridge
TAG=policy-v1
docker buildx build --platform linux/amd64 --build-arg VERSION="$TAG" \
  --build-arg REVISION="$(git rev-parse HEAD)" -t "$REPO:$TAG" --push .
```

Set `driver.image.repository` to the repository and `driver.image.tag` to the tag in your broker values. The [Dockerfile](../Dockerfile) builds with CGO for SQLite. A registry login and a configured Buildx builder are required. For a private registry, ensure the Gateway Pod and the one-time initialization Job can both pull the image.

## Choose the right example

All HCV deployments use explicit workspace Broker bindings and Vault role ACLs.
Start with `workspace-policy-values.yaml` or `broker-values.yaml`. Use
`privatejwt-values.yaml` for Broker-backed token exchange and adapt only the
database settings from `postgres-values.yaml` when needed. The default
`broker.checkInterval: 0s` disables optional observation-triggered HCV checks.
A positive interval uses official OpenShell v0.1.11 metadata APIs and native
`stable_placeholder` opt-in with the local Gateway client mTLS. See the
[contract and single-pair limits](../README.md#refresh-and-official-openshell-compatibility);
no companion interface or modified OpenShell build is required.

## Storage choices

The Helm chart uses SQLite on a dedicated volume by default. Use one active writer and a filesystem with reliable locking. An existing claim can be selected with `storage.existingClaim`. The chart keeps its SQLite volume when the release is removed. Switching storage backends does not migrate existing data.

A standalone driver can use an in-memory SQLite database for disposable tests. Every restart creates an empty store. Existing provider handles can no longer be resolved. This setting is unavailable through the current Helm chart. The easiest way to test without maintaining a local service is [the existing lab](policy-lab.md).

## Managed credentials

By default the walkthrough accepts Vault references. If your Gateway needs to store ordinary credentials such as SSH host keys, review `storage.allowManaged` separately. Enabling it allows encrypted storage of ordinary values supplied by Gateway. Keep business secrets in Vault and submit only their references.

## PostgreSQL

Use an image with PostgreSQL support and a [dedicated database](../charts/openshell-credential-bridge/examples/postgres-values.yaml). The connection string is also called a DSN. Store it in a protected file without a trailing newline or surrounding spaces. The file can contain up to 16 KiB.

```sh
kubectl -n openshell create secret generic tenant-a-bridge-postgres \
  --from-file=dsn=/secure/path/postgres.dsn
```

Set `storage.backend` to `postgres` and `storage.postgres.existingSecret` to the Secret name. Use `dsn` as the Secret key. Keep the existing encryption settings. The chart omits the SQLite volume.

Run the one-time initialization Job for a fresh schema. It needs permission to create tables. Runtime needs permission to read and update the records. Keep both tables in the same schema and use the same logical database for every connection. Use a direct connection or session pooling because initialization uses a session-level advisory lock. Transaction pooling is unsupported.

The driver checks the schema and encryption key at startup. Restore the complete store with its original key if validation fails. There is no automatic migration from SQLite.

## Bridge-managed `private_key_jwt` profiles

The optional `privateKeyJWT` controller is a reference-only integration. It never
sends a raw access token to Gateway or `StoreCredential`, and it keeps minted
tokens, assertions, PEMs, and refresh state in process memory. Ordinary managed
credential storage remains an independent setting: `storage.allowManaged` may be
`true` for existing credential workflows without persisting privatejwt tokens.

Set `privateKeyJWT.enabled: true` to discover refresh contracts from custom
ProviderProfiles. Bridge does not take a deployment profile whitelist, and Helm
does not set `profileID`, `workspaces`, or `registrationID`. `Provider.type` is
the OpenShell profile ID. Profile administrators own native `refresh.token_url`
and the other non-secret parameters; Bridge trusts that configuration and does
not add an IdP host allowlist or extra scope restrictions. Private keys are read
through the explicit workspace Broker role and its Vault document ACLs. Tokens and PEMs stay in
process memory.

At the default `info` log level, Bridge records controller startup, discovered
managed profiles and credentials, source reads/rotations, token exchange
start/success/failure, and Gateway generation publication acceptance or pending
retry. Successful exchanges include expiry, next-refresh time, trigger, and
latency; HTTP failures are classified as TLS, timeout, network, status, or
invalid response without logging status bodies. Gateway acceptance is not a
claim that Supervisor has already applied the environment. Memory-token cache
hits are `debug`; resolve failures are `warn` with workspace/provider/profile/
credential and a sanitized request ID. Logs never contain PEMs, tokens, JWTs,
Bearer values, complete `hcv:` locators, request forms, URLs with query/userinfo,
or upstream response bodies.

Use the [Helm example](../charts/openshell-credential-bridge/examples/privatejwt-values.yaml) together with the [sample provider profile](../charts/openshell-credential-bridge/examples/privatejwt-profile.yaml).

For the Helm chart, set `gatewayClient.existingSecret` to a dedicated Secret with
`tls.crt` and `tls.key`, and set `gateway.fsGroup` to the Bridge's nonroot-readable
group. In same-CA mode, the Secret must also provide `ca.crt`; the chart mounts it
read-only at `/run/secrets/gateway` without `subPath`. If the Gateway server uses a
different trust CA, configure `gatewayClient.serverCA.existingSecret` or
`existingConfigMap` instead; that separate source supplies `ca.crt`, so the client
Secret needs only the certificate and key. Bridge loads those files with the
standard TLS library and does not apply extra OU, CN, EKU, or file-mode admission
checks. You may set `gatewayClient.existingSecret: openshell-client-tls` to reuse
the ordinary Gateway client Secret. Whether that identity can call workspace APIs
is still decided by the live Gateway authentication configuration; an ordinary
user certificate is not guaranteed to be authorized. If Gateway operator
authentication is enabled, the Gateway server still requires `OU=operator`.

A credential is Bridge-managed only when both are true: native
`credentials[].refresh.strategy` is `external` (proto `EXTERNAL`), and the profile
annotation `openshell.ai/credential-bridge/v1/credentials.<name>.kind` is
`private_jwt_refresh`. There is no profile-wide `kind`. Ordinary static or `hcv:`
credentials, unmarked `external` entries, and Gateway-owned refresh strategies
(`oauth2_*`, `github_app_installation`, and similar) are left to Gateway. Each
managed credential has its own client, private key, IdP, and in-memory cache.

Use OpenShell v0.1.11 credential fields for the grant itself. Do not invent
`credentials[].annotations` or `credentials[].parameters`; those are not in the
profile schema. Native fields, not copied into annotations:

- `name` — Bridge identity and annotation namespace
- `env_vars` — aliases share one grant; `env_vars[0]` is the primary injection key
- `refresh.token_url`, `refresh.scopes`, `refresh.refresh_before`

Do not use `refresh.max_lifetime` as the JWT assertion TTL. Bridge-only knobs live
in profile `annotations` under prefix `openshell.ai/credential-bridge/v1/`:

| Annotation key | Role |
| --- | --- |
| `credentials.<name>.kind` | Must be `private_jwt_refresh` to opt in |
| `credentials.<name>.private_key_ref` | `hcv:` locator for the signing key |
| `credentials.<name>.access_token_ref` | Stable `hcv:` identity for the in-memory registry |
| `credentials.<name>.client_id` | OAuth client id |
| `credentials.<name>.audience` | Optional; defaults to `refresh.token_url` |
| `credentials.<name>.assertion_algorithm` | Optional; `RS256` (default) or `PS256` |
| `credentials.<name>.certificate_thumbprint` | Required for `PS256`; unpadded base64url SHA-256 of registered certificate DER; rejected with RS256 |
| `credentials.<name>.assertion_ttl` | Optional; default `120s` |
| `credentials.<name>.source` | Optional `vault`; other sources are rejected |
| `credentials.<name>.token_timeout` | Token HTTP timeout |
| `credentials.<name>.insecure_skip_verify` | Optional boolean; default `false`. When `true`, only this credential's OAuth token HTTP client skips TLS CA and hostname verification. Gateway mTLS and Vault TLS are unchanged. This is MITM-risky; prefer a trusted CA. |

For Microsoft Entra application certificate credentials, upload the public X.509
certificate to the application's **Certificates & secrets > Certificates** and
keep its matching RSA private key (at least 2048 bits, PKCS#1 or PKCS#8 PEM) in
the explicitly selected workspace Broker Vault role. Vault Transit is not used.
Set these per-credential annotations (replace `access_token` with the credential
name), alongside the existing `kind`, `client_id`, `private_key_ref`, and
`access_token_ref` annotations:

```yaml
annotations:
  openshell.ai/credential-bridge/v1/credentials.access_token.assertion_algorithm: PS256
  openshell.ai/credential-bridge/v1/credentials.access_token.certificate_thumbprint: "<base64url-SHA256-of-certificate-DER>"
```

Set the credential's native `refresh.token_url` to
`https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token` and, for Azure
DevOps, `refresh.scopes` to
`["499b84ac-1321-427f-aa17-267ca6975798/.default"]`. Set `client_id` to the Entra
application (client) ID. Audience defaults to that token endpoint; issuer and
subject both use the client ID. PS256 adds `typ: JWT`, `x5t#S256`, and `nbf`
and signs using RSA-PSS/SHA-256 with a 32-byte salt.

Compute the thumbprint from the registered certificate, for example:

```sh
openssl x509 -in certificate.pem -outform DER |
  openssl dgst -sha256 -binary |
  openssl base64 -A | tr '+/' '-_' | tr -d '='
```

Supply this value directly in configuration; it must decode to exactly 32 bytes
in canonical unpadded base64url form. A SHA-1 portal thumbprint or hexadecimal
digest is not this value. Validation checks encoding and length; the operator
must ensure the thumbprint identifies the registered certificate matching the
private key. Rotate the private key and thumbprint together; annotation changes
invalidate the old contract's cached token and retry state at discovery.
Omitting both settings preserves legacy RS256 assertions. See Microsoft's
[certificate assertion format](https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials#assertion-format).

Unknown annotations are ignored. Annotations must not contain PEMs, tokens, or
bearer values. See `charts/openshell-credential-bridge/examples/privatejwt-profile.yaml`.
Import with the standard custom-profile CLI (`openshell profile lint` / `import`;
import is create-only, and `openshell profile update` needs `resource_version`).

Provider discovery uses an internal 60s cadence. Known access tokens use their
actual expiry minus native `refresh_before` (default 60s), with half-lifetime
overlap protection for short tokens. Warm tokens do not poll signing keys.
Deadline and publication retries wake the same internal scheduler; lazy minting
also wakes it without waiting for the next discovery. A failed expired HCV read
never falls back to a stale value. Public source/provider polling knobs are
removed and rejected. See the [refresh contract](../README.md#refresh-and-official-openshell-compatibility). `access_token_ref` is the stable hcv identity for
the in-memory registry; Bridge does not rewrite it. On a cache miss or after restart, the registry refreshes the token
synchronously; a locator not owned by a registered synthetic output is an ordinary HCV read
and still requires the same live workspace Broker identity and Vault ACLs. Each changed token is held transiently, installed in the owner-bound
in-memory registry, and published through CAS `UpdateProvider` using only expiry
and a random, non-secret controller-owned delivery-generation nonce. Source-change
fingerprints stay internal and are never logged, metered, sent to Gateway, or
persisted. Missing delivery receipts remain pending and retry with bounded
exponential backoff and jitter.

OpenShell v0.1.11 does not expose a runtime-capability query. The external
`credential-bridge` UDS driver and Gateway CredentialRuntime must therefore be
enabled as an explicit deployment prerequisite; Bridge does not claim to detect
it automatically. No Vault write allowlist is required for privatejwt, and Vault
KV history is not modified by the controller.

## Low-level operator code

The internal Vault transport and field-writer helpers retain their independently
scoped caller contracts and tests. They are not exposed through a Bridge RPC,
management listener or CLI and do not authorize HCV reads. Static role/JWT file
settings are not accepted by the Bridge configuration loader. The runtime always
obtains HCV credentials through explicit workspace Broker TokenRequests.
