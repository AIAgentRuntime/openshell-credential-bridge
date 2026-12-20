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

All paths in this table refer to the [chart examples](../charts/openshell-credential-bridge/examples/README.md). Start with a single mode. The settings for static identities and field registration are intentionally separate from the workspace-based installation.

| Requirement | Starting point | Important boundary |
| --- | --- | --- |
| One service account per workspace | `workspace-policy-values.yaml` | Native Kubernetes TokenRequest and Vault policies. No management listener. |
| One Gateway account trusted by Vault | `bridge-values.yaml` | Static mode uses configured path restrictions and the Gateway's projected JWT. |
| Several Vault roles trust the same Gateway account | `workspace-identities-values.yaml` | A caller with that account may sign in under any role that trusts it. Review fallback access. |
| Explicit field registration | `broker-values.yaml` | Requires a protected management API. See [registration mode](tenant-api-testing.md). |
| Push Vault changes into running sandboxes | `vault-inject-values.yaml` | Requires the management API and Gateway client mTLS. See the [vault inject walkthrough](use-case-vault-inject.md). |
| Vault Agent or CSI supplies files | `files-vault-agent-values.yaml` or `files-csi-values.yaml` | Uses exact file mappings. Incompatible with the Vault broker. |
| OAuth token exchange | `privatejwt-values.yaml` | Requires a provider profile and Gateway client authentication. Incompatible with the workspace broker. |
| PostgreSQL | `postgres-values.yaml` | Use only the database settings when adapting the workspace example. |

The [raw deployment templates](../deploy/README.md) illustrate the static setup. They are maintained separately from the Helm walkthrough.

## Storage choices

The Helm chart uses SQLite on a dedicated volume by default. Use one active writer and a filesystem with reliable locking. An existing claim can be selected with `storage.existingClaim`. The chart keeps its SQLite volume when the release is removed. Switching storage backends does not migrate existing data.

A standalone driver can use an in-memory SQLite database for disposable tests. Every restart creates an empty store. Existing provider handles can no longer be resolved. This setting is unavailable through the current Helm chart. The easiest way to test without maintaining a local service is [the existing lab](policy-lab.md).

## Managed credentials

By default the walkthrough accepts Vault references. If your Gateway needs to store ordinary credentials such as SSH host keys, review `storage.allowManaged` separately. Enabling it allows encrypted storage of ordinary values supplied by Gateway. Keep business secrets in Vault and submit only their references.

## Mounted credential files

Use an image that supports the file reader. The same provider reference syntax works with a file for each field. The Bridge reads the file again on each request and preserves the bytes, including a trailing newline. It does not contact Vault or fall back to another source in this mode.

1. Choose [Secrets Store CSI](../charts/openshell-credential-bridge/examples/files-csi-values.yaml) with its [SecretProviderClass](../charts/openshell-credential-bridge/examples/files-csi-secretproviderclass.yaml), or a [Vault Agent sidecar](../charts/openshell-credential-bridge/examples/files-vault-agent-values.yaml) with its [Agent configuration](../charts/openshell-credential-bridge/examples/files-vault-agent-configmap.yaml).
2. Set `reader.backend` to `files`. Map each mount, logical path and field to a file beneath an approved mount root. Use a mount name without an internal or final `/data` segment. The parser splits on the first `/data/`.
3. Mount the credential directory read-only in the Bridge. Avoid `subPath` on rotating credential files. For Vault Agent, keep the producer before OCB and wait for the first nonempty file before starting OCB.
4. Test both a valid read and rotation. Missing, empty, oversized, invalid UTF-8 and non-regular files fail. Paths that escape an approved root fail. A response over 16 MiB or beyond the shared response budget returns `ResourceExhausted`.

## PostgreSQL

Use an image with PostgreSQL support and a [dedicated database](../charts/openshell-credential-bridge/examples/postgres-values.yaml). The connection string is also called a DSN. Store it in a protected file without a trailing newline or surrounding spaces. The file can contain up to 16 KiB.

```sh
kubectl -n openshell create secret generic tenant-a-bridge-postgres \
  --from-file=dsn=/secure/path/postgres.dsn
```

Set `storage.backend` to `postgres` and `storage.postgres.existingSecret` to the Secret name. Use `dsn` as the Secret key. Keep the existing encryption settings. The chart omits the SQLite volume.

Run the one-time initialization Job for a fresh schema. It needs permission to create tables. Runtime needs permission to read and update the records. Keep both tables in the same schema and use the same logical database for every connection. Use a direct connection or session pooling because initialization uses a session-level advisory lock. Transaction pooling is unsupported.

The driver checks the schema and encryption key at startup. Restore the complete store with its original key if validation fails. There is no automatic migration from SQLite.

## Vault inject (provider refresh)

`vaultInject.enabled` lets a tenant mapping entry name one or more Gateway provider
credentials (`mapping[].inject`: provider name and credential key). The mapping's
existing rotation loop reads the Vault field; when the value changes (and once on
first observation after onboarding or restart), Bridge calls Gateway
`UpdateProvider` with only the entry's derived `hcv:<mount>/data/<logical>#<key>`
reference over the client-mTLS Gateway connection, after dropping that reference
from the workspace's read cache. Gateway re-stores the reference through the
credential driver, advances the provider revision and re-delivers the credential
to attached sandboxes; with `stable_placeholder: true` the sandbox placeholder is
unchanged and the next resolution reads the new Vault value. No resolved value is
sent to Gateway. A failed push is retried on the next mapping rotation tick.
Targets require the Gateway client configuration (`gateway.*`) and
`reader.backend: vault`; the tenant namespace is the workspace. The
[step-by-step walkthrough](use-case-vault-inject.md) provisions a test tenant and
verifies the flow by hand.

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
through existing Vault prefixes or exact file mappings. Tokens and PEMs stay in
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
| `credentials.<name>.source` | Optional `vault` or `files` |
| `credentials.<name>.source_poll_interval` | Private-key reread cadence |
| `credentials.<name>.token_timeout` | Token HTTP timeout |
| `credentials.<name>.insecure_skip_verify` | Optional boolean; default `false`. When `true`, only this credential's OAuth token HTTP client skips TLS CA and hostname verification. Gateway mTLS and Vault TLS are unchanged. This is MITM-risky; prefer a trusted CA. |

For Microsoft Entra application certificate credentials, upload the public X.509
certificate to the application's **Certificates & secrets > Certificates** and
keep its matching RSA private key (at least 2048 bits, PKCS#1 or PKCS#8 PEM) in
the existing Vault KV reader or mounted-file reader. Vault Transit is not used.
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

Helm `privateKeyJWT.providerPollInterval` (default `60s`) is the global Gateway
`ListProviders` discovery interval. `access_token_ref` is the stable hcv identity for
the in-memory registry; Bridge does not rewrite it. On a cache miss or after restart, the registry refreshes the token
synchronously; if no binding is registered, normal hcv resolution remains the
fallback. Each changed token is held transiently, installed in the owner-bound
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
