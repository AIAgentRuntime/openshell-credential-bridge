# OpenShell Credential Bridge design

The Bridge is an external credential driver for the unmodified OpenShell v0.1.11 Gateway. A tenant runs one Gateway and one Bridge, sharing a private Unix socket. The Gateway's own database stores opaque references to credentials; the Bridge's separate SQLite database holds the durable credential records. There is no network credential listener or fallback driver.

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

## Durable storage

SQLite is hosted on a dedicated tenant PVC with correct local-style filesystem locking, not the Gateway's SQLite file or a shared NFS filesystem. Run one active Gateway replica, including during upgrades. The operator supplies a stable 256-bit KEK as a read-only binary file. Each managed credential write encrypts the value with its own random data encryption key and uses AES-256-GCM to wrap that key with the KEK. Authenticated metadata binds the ciphertext to the credential's identity and scope. The database layer only receives managed ciphertext and Vault reference metadata; it does not receive Vault-resolved values or a KEK.

The offline `--init-storage` operation initializes a new database with its key. Normal startup refuses missing storage or a missing or wrong KEK. Protect database backups and key backups separately; restore the matching pair. Key rotation and importing records from another driver are not supported.

## Startup and deployment

The [Helm chart](../charts/openshell-credential-bridge/README.md) installs non-secret configuration and a separate, opt-in storage bootstrap Job. Only the Bridge sidecar mounts the database, KEK and Vault token in the Gateway Pod. The bootstrap Job mounts the database and KEK but no service-account token. The Gateway keeps its own Kubernetes and peer credentials and never receives the Vault token.

A non-root init container creates a private socket directory on a dedicated `emptyDir`. The Bridge serves the socket only after its database and KEK are validated. A native sidecar startup probe negotiates the protocol before Kubernetes starts the Gateway. With `vault.failFast: false`, managed RPCs continue while Vault is unavailable; Vault-backed operations that need a read fail. With `vault.failFast: true`, an initial Vault auth failure prevents the socket from becoming ready. The probe itself does not read credentials or check Vault.

Credentials may be present in authorized process memory at resolve time. Restrict Pod exec and debug access, do not enable core dumps or payload logging, and do not expose the socket or metrics outside their intended boundaries. See [Security](../SECURITY.md).

## Acceptance

Before production use, validate the complete tenant deployment with the target Gateway release, Kubernetes and real Vault. Exercise sandbox creation and SSH (including Pod restart with unchanged identity), provider references and rotation across cache expiry, managed OAuth refresh including staged cleanup, owner and path denial, Vault outage and recovery with both startup modes, and rejection of a missing database or wrong key. Use synthetic secrets and ensure resolved Vault values and managed plaintext do not appear in SQLite, WAL files, or logs. The protocol fixtures are not a substitute for these deployment checks.
