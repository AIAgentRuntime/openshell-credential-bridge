# OpenShell Credential Bridge

Give OpenShell the **location** of a password in HashiCorp Vault. When an application needs it, OpenShell Gateway asks the Bridge (OCB) to read it using the workspace's identity.

| I want to… | Start here |
| --- | --- |
| Run an isolated acceptance check | [Use the Broker test matrix](docs/policy-lab.md) |
| Use a Vault field in my application | [Set one provider credential](docs/workspace-broker.md) |
| Keep running sandboxes current when Vault rotates | [Enable active HCV reconciliation](#active-hcv-binding-refresh-local-protocol-extension) |
| Install OCB alongside OpenShell Gateway | [Follow the Helm guide](charts/openshell-credential-bridge/README.md) |
| Find out which names to put in the configuration | [Send this checklist to the Vault team](docs/enterprise-hcv-tenancy.md) |
| Fix a failed read | [Check the deployment](docs/gateway-install-verification.md) |

## What does a user enter?

Suppose the Vault team gives you a document at `/v1/secret/data/finance/prod/mysql` with a field called `password`. If your provider expects `DB_PASSWORD`, configure this credential in OpenShell.

```text
DB_PASSWORD=hcv:secret/data/finance/prod/mysql#password
```

The document path can follow your company's existing naming scheme. The workspace name never needs to appear in that path.

## What does the platform team configure?

Enable the broker and give it one identity per workspace. This is the identity section of the [Helm values file](charts/openshell-credential-bridge/examples/workspace-policy-values.yaml).

```yaml
broker:
  enabled: true
  audience: vault
tenant:
  workspaces:
    - workspace: t-00000-os-1-rt
      sa: vault-sa
      role: runtime-one-reader
```

Gateway sends the authenticated workspace with the request. The Bridge asks Kubernetes for a temporary token for that workspace's service account, signs in to Vault with the selected role and reads the requested document. Vault policy decides which documents the role can read. Unknown workspaces are denied.

**No separate OCB configuration file or registration request is needed from users.** Helm generates the driver configuration. Users never provide a Kubernetes token, Vault token or path list.

## What survives a restart?

- Temporary tokens and the returned Vault values stay in memory in OCB. Ordinary HCV reads go to Vault unless an explicit request TTL is configured.
- The workspace list comes from Helm. The running Bridge loads it into memory at startup.
- The default Helm installation keeps credential references on a persistent volume so existing providers work after a restart. Keep the volume and its encryption key together when planning backups.

The [architecture guide](docs/design.md) explains these boundaries. See the [documentation index](docs/README.md) for testing, optional integrations and developer guides.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE) · [Attribution](NOTICE)

### Active HCV binding refresh (local protocol extension)

Ordinary HCV refresh uses two global settings together under `broker`; PKJWT
uses its existing per-profile lead:

- `broker.requestTTL` (default `0s`, max 24h): ordinary HCV request caching.
  Zero always reads Vault. A hit lasts only until fetch time + TTL. At expiry,
  Bridge reads Vault; unchanged data advances the successful fetch time, changed
  data replaces the value. Any failed expired read returns an error, never stale data.
- `broker.checkInterval` (default `0s`): zero disables background HCV refresh;
  a positive cadence (1s–24h) enables fresh discovery and reads for committed
  handles in configured workspaces, independently of request TTL.
- ProviderProfile `credentials[].refresh.refresh_before` (default `60s`): PKJWT
  access-token refresh lead. A valid token outside its lead window does not even
  read the signing key. When due, Bridge fetches the key fresh and exchanges a
  new token, then publishes generation metadata through the matching Gateway.

Existing Gateways remain compatible with `broker.checkInterval: 0s` (the chart
default); no inventory RPC is called in that mode. Positive cadence requires
`broker.enabled: true`, explicit `tenant.workspaces`, operator mTLS, and the
companion OpenShell inventory extension, which is still local and is not claimed
to be supported by upstream Gateway releases. Request TTL alone needs neither a
Gateway client nor that inventory API. If a configured Gateway reports
`Unimplemented`, Bridge logs a clear diagnostic and stops background checks;
upgrade Gateway and restart Bridge to resume. It does not switch discovery or
authorization paths.

The matching Gateway must implement `ListActiveCredentialBindings`. This
operator-mTLS-only metadata API requires a named workspace and driver, returns
committed opaque handles without values or handle metadata, and paginates a
60-second snapshot. Lost/expired snapshots return `ABORTED`; restart listing.
Gateway snapshots are bounded to 10,000 providers and 16 concurrent lists.
Bridge accepts at most 20,000 bindings per workspace snapshot and prunes
publication bookkeeping only after a complete scoped snapshot. Every
publication rechecks the immutable provider identity and exact discovered
resource version and uses CAS. Inventory is never a Vault scan. The watcher
excludes profile-owned PKJWT outputs even before registry initialization and
never handles managed values.

Cold discovery performs one controlled generation publication. Successful
publication state is separate from request caching; unchanged values are read
fresh without repeated publications. Generation metadata is random and
nonsecret; no resolved values enter provider updates. Gateway acceptance does
not prove supervisor application. Deny/not-found/authentication failures evict
cached values. Transient failures do not extend cache freshness. Polling and
control-plane outages leave a detection window; immediate runtime revocation
is not guaranteed.

PKJWT uses the authenticated issuer response's bounded positive `expires_in`,
including for opaque tokens; decoding an unsigned JWT is not signature validation
and is not used to invent an expiry. A lead covering the entire token lifetime
uses half that lifetime for overlap protection. Internal scheduling wakes for
known token deadlines and bounded retries independently of provider discovery
(internally every 60s); missing/expired registered bindings can also mint lazily.
Issuer/key-source failures retain an old token only until its original hard
expiry. Pending publication retries reuse a still-valid minted token. Contract
changes retire old bindings at successful discovery; signing-key rotation alone
is consumed at the next due exchange. Deadlines are best effort under I/O latency,
load, outages and replica-local scheduling, not a seamless-availability guarantee.
Two replicas do not coordinate token mints or invalidate each other's request
caches; each retains the same strict owner/role and Gateway CAS checks. With a
positive request TTL, a cache hit can still return a previously allowed value
until that fixed deadline if this replica has not observed a hard denial.

The former `broker.staleIfError`, `activeHCV`,
`privateKeyJWT.providerPollInterval`, and profile `source_poll_interval` are removed
and rejected. Replace the old active block with a positive `broker.checkInterval` or
`0s` to disable it. Gateway acceptance still does not prove sandbox application;
already-installed values are not stripped by Bridge when a future read fails.

All HCV reads, including ordinary references, active refresh and PKJWT signing
inputs, use the explicit workspace Broker role's Vault ACLs. A KV document/path
grant includes all sibling fields in that object. Field selectors and transforms
choose data; they are not Bridge authorization rules. Unknown workspaces have
no default, system, static-role or ambient identity fallback.

This is a breaking HCV configuration change. Read prefixes, field mappings,
static role maps/projected Vault login tokens, files-backed HCV, mapping-driven
VaultInject and the mapping management API/CLI have been removed. Old config
keys are rejected; there are no compatibility aliases or replacement locator
schemes. Every `hcv:` locator requires a live configured Broker identity.
Independently existing non-HCV managed/bootstrap storage remains available with
`storage.allowManaged: true`, including when Broker is disabled.
