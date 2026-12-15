# OpenShell Credential Bridge design

The Bridge is an external credential driver for the unmodified OpenShell v0.1.11 Gateway. A tenant runs one Gateway and one Bridge, sharing a private Unix socket. The Gateway's own database stores opaque references to credentials; the Bridge's separate SQLite or PostgreSQL ObjectStore holds the durable credential records. There is no network credential listener or fallback driver.

## Routing and lifetime

| Request | Vault reference | Managed credential |
| --- | --- | --- |
| Store | Validate `hcv:<mount>/data/<logical-path>#<key>` and the configured mount/prefix allowlist; store reference metadata without contacting Vault. | If managed storage is explicitly enabled, encrypt the value and persist it. |
| Resolve | Check ownership and the current allowlist, then read the requested KV v2 field or use a fresh cache entry. | Check ownership and decrypt the stored value. |
| Delete | Remove the reference, not the Vault data. | Remove the encrypted record. |

Handles are randomly allocated and opaque. Records bind the handle to workspace, provider identity, and credential key; staged writes are isolated by object identity. An update with an existing handle checks ownership, object identity, backend and record version, and does not convert a handle from one backend to another. A new write without an existing handle creates its own record. A failed batch resolve returns no partial credentials. Listing stored credentials is not supported.

The Gateway's credential protocol does not carry trustworthy provenance for an ordinary value. A business credential must be submitted as an `hcv:` reference, not retrieved from Vault and submitted in plaintext. Vault failures never route a reference to managed storage.

## Vault boundary

Kubernetes auth uses a rotating Vault-audience JWT projected only to the Bridge. The Vault role binds the Pod namespace and ServiceAccount; Vault ACLs limit `read` to the relevant KV v2 data paths. The Bridge independently checks configured mount and logical path prefix pairs. Vault Enterprise deployments can configure a namespace and a private CA.

The cache is in memory, bounded, and initialized empty on restart. A value is read again on demand after its TTL. When that read fails, the expired value is not served. No events or background secret polling are required. Vault authentication and token lifecycle maintenance are separate from secret reads.

## Profile-registered `private_key_jwt`

The optional controller discovers concrete Providers through the generated
OpenShell v0.1.11 client. Deployment only sets `privateKeyJWT.enabled`; it does
not enumerate `profileID`, workspaces, or `registrationID`. `Provider.type` is
the imported custom profile ID. A credential is managed only when native
`refresh.strategy` is `external` and profile annotation
`openshell.ai/credential-bridge/v1/credentials.<name>.kind` is
`private_jwt_refresh`. Unmarked credentials — ordinary static or `hcv:` values,
other Gateway refresh strategies, or `external` without that kind — are left to
Gateway. Each managed credential is an independent contract: its own client,
private key, IdP, `access_token_ref`, and in-memory cache. No OAuth or Vault
field falls back to Gateway or another credential.

Native profile fields supply `name`, `env_vars`, `refresh.token_url`,
`refresh.scopes`, and `refresh.refresh_before`. `env_vars` aliases share one
grant; `env_vars[0]` is the primary injection key. Bridge-only knobs
(`private_key_ref`, `access_token_ref`, `client_id`, optional `audience`,
`assertion_ttl`, `source`, `source_poll_interval`, `token_timeout`) live in
profile `annotations` namespaced by `credentials.<name>`. The schema has no
`credentials[].annotations` or `credentials[].parameters`. Annotations never
carry PEM, token, or bearer material. `refresh.max_lifetime` is not the JWT
assertion TTL.

Runtime state is keyed by workspace, provider ID, and credential name, with a
separate workspace/output-reference shared state for single-flight token
minting; it is never stored. A credential may select `vault` or `files` for its
private-key input and controls source reread cadence with
`source_poll_interval`; workspace polling is reserved for Gateway instance
discovery. Vault mode uses the workspace-authorized SDK reader; files mode uses
exact mounted-file root mappings for the private-key input and reopens the
mapped file on every poll. `access_token_ref` is a stable, driver-readable hcv
binding and managed credentials may not share one reference. No Vault write
allowlist is needed for privatejwt.

For each exchange the Bridge reads and internally fingerprints the authorized
input, signs a fresh RS256 RFC 7523 assertion, and installs the resulting token
in an owner/profile-bound in-memory registry. It then performs CAS
`UpdateProvider` with only expiry and a random, non-secret controller-owned
delivery-generation nonce in a reserved Provider config key. Providers matching
one profile share single-flight token state, while each consumer still performs
its own Gateway CAS/delivery publication. The source fingerprint and delivery
nonce are separate: value-derived digests never enter logs, metrics, Gateway
fields, references, or persistence. Raw access tokens, PEMs, assertions and
Gateway bearer values never enter Gateway or Bridge credential storage. A missing
Gateway delivery receipt keeps the last-good publication and retries the pending
update with bounded backoff and jitter; persistent no-receipt states do not
terminate the controller and shutdown cancels them. Registry state is pruned
when the last matching Provider is deleted and rebuilt after restart through a
fresh exchange. Gateway API/audit records may expose the opaque nonce.

This mode requires the external `credential-bridge` UDS driver,
`gatewayCredentialRuntime: true`, and an existing provider-owned hcv binding for
each `accessTokenRef`. OpenShell v0.1.11 does not expose a capability query, so
the prerequisite is an explicit operator declaration. `storage.allowManaged` is
independent: legacy managed credentials may remain enabled, while privatejwt
tokens stay out of managed storage.

## Tenant identity resolution

A workspace onboarded through `PUT /api/v1/tenants` resolves its `hcv:` references
under that tenant's own Identity Manager persona (its Vault role and optional
foreign service-account JWT), not under `vault.auth.role` or a
`vault.auth.roles` mapping. The lookup is performed per resolve, so onboarding
or removing a tenant takes effect without rebuilding the driver. Tenant-prefix
confinement and the process-wide allowlist still apply before the identity is
consulted. If an onboarded tenant's identity is unavailable, the workspace
fails closed: it resolves under no identity instead of inheriting
`vault.auth.role` or a `vault.auth.roles` mapping.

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
`reader.backend: vault`; the tenant namespace is the workspace.

## Mounted-file boundary

An explicit file Reader can replace direct Vault reads without changing `hcv:` references, handles, ownership checks, allowlist authorization, or RPC status mapping. Deployment configuration maps each exact mount/path/key identity to one file below one of several configured read-only roots. The Reader retains paths only, resolves symlinks inside the root, and opens the resolved regular file for every request. It preserves file bytes as the string value, does not use the Vault value cache, and observes CSI or renderer atomic rotation on the next resolve. Missing, empty, unmapped, non-regular, and root-escaping targets fail closed. When private_key_jwt uses files mode, the private-key input must be mapped; the stable output binding may retain a mapping only as an ordinary hcv fallback. File mode creates no Vault client and needs no Vault authentication configuration.

## Durable storage

SQLite remains the default and is hosted on a dedicated tenant PVC with correct local-style filesystem locking, not the Gateway's SQLite file or a shared NFS filesystem. PostgreSQL is an explicit external-library alternative and does not mount the SQLite PVC. Run one active Gateway replica, including during upgrades, for both backends.

The operator supplies a stable 256-bit KEK as a read-only binary file. Each managed credential write encrypts the value with its own random data encryption key and uses AES-256-GCM to wrap that key with the KEK. Authenticated metadata binds the ciphertext to the credential's identity and scope. The database layer receives only managed ciphertext and reference metadata; it does not receive resolved values or a KEK.

The offline `--init-storage` operation initializes a new schema with its key verifier. PostgreSQL initialization is serialized with a transaction advisory lock. Normal startup performs no DDL and refuses missing/unsupported schema or a missing/wrong KEK. It selects and retains the validated `current_schema` for runtime-qualified metadata and object SQL; later `search_path` changes cannot redirect CRUD to another schema, and loss of the selected tables fails closed. Its DSN is read from a Secret-mounted file and never belongs in configuration output. During runtime, the DSN and any HA, DNS, or proxy route must continue to resolve to the same logical PostgreSQL database whose schema and KEK were validated. The Bridge reconnects according to the DSN but does not identify or reject a switch to an independent database; operators own that deployment guarantee, and a single hostname does not prove backend identity. Session pooling is supported only under that same-logical-database condition; transaction pooling is unsupported. Protect database backups and key backups separately; restore the matching pair. Choosing PostgreSQL for new writes and moving existing SQLite records are separate operations: this implementation provides no data migration, key rotation, MySQL backend, or record-import tool.

## Startup and deployment

The [Helm chart](../charts/openshell-credential-bridge/README.md) installs non-secret configuration and a separate, opt-in storage bootstrap Job. In SQLite mode only the Bridge mounts the PVC; in PostgreSQL mode only the Bridge mounts the DSN Secret file. The Bridge always mounts the KEK. The bootstrap Job mounts the selected storage inputs and KEK but no service-account token. The Gateway keeps its own Kubernetes and peer credentials and never receives the Vault token, DSN, KEK, or mounted credential files.

A non-root init container creates a private socket directory on a dedicated `emptyDir`. The Bridge serves the socket only after its database and KEK are validated. A native sidecar startup probe negotiates the protocol before Kubernetes starts the Gateway. With `vault.failFast: false`, managed RPCs continue while Vault is unavailable; Vault-backed operations that need a read fail. With `vault.failFast: true`, an initial Vault auth failure prevents the socket from becoming ready. The probe itself does not read credentials or check Vault.

Credentials may be present in authorized process memory at resolve time. Restrict Pod exec and debug access, do not enable core dumps or payload logging, and do not expose the socket or metrics outside their intended boundaries. See [Security](../SECURITY.md).

## Acceptance

Before production use, validate the complete tenant deployment with the target Gateway release, Kubernetes and real Vault. Exercise sandbox creation and SSH (including Pod restart with unchanged identity), provider references and rotation across cache expiry, managed OAuth refresh including staged cleanup, owner and path denial, Vault outage and recovery with both startup modes, and rejection of a missing database or wrong key. Use synthetic secrets and ensure resolved Vault values and managed plaintext do not appear in SQLite, WAL files, or logs. The protocol fixtures are not a substitute for these deployment checks.
