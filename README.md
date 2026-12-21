# OpenShell Credential Bridge

Give OpenShell the **location** of a password in HashiCorp Vault. When an application needs it, OpenShell Gateway asks the Bridge (OCB) to read it using the workspace's identity.

| I want to… | Start here |
| --- | --- |
| See it working on the existing lab cluster | [Run four checks on 190](docs/policy-lab.md) |
| Use a Vault field in my application | [Set one provider credential](docs/workspace-broker.md) |
| Keep running sandboxes current when Vault rotates | [Push Vault changes to provider credentials](docs/use-case-vault-inject.md) |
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

- Temporary tokens and the returned Vault values stay in memory in OCB. Every provider read goes back to Vault.
- The workspace list comes from Helm. The running Bridge loads it into memory at startup.
- The default Helm installation keeps credential references on a persistent volume so existing providers work after a restart. Keep the volume and its encryption key together when planning backups.

The [architecture guide](docs/design.md) explains these boundaries. See the [documentation index](docs/README.md) for testing, optional integrations and developer guides.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE) · [Attribution](NOTICE)

### Active HCV binding refresh (local protocol extension)

`activeHCV.enabled: true` enables automatic discovery of committed Bridge
credential handles in explicitly configured broker workspaces. It requires
`broker.enabled: true`, `broker.policyOnly: true`, Vault reader mode, and
`vaultInject.enabled: false`. Configure
`activeHCV.pollInterval` explicitly (1s–24h). `broker.requestTTL` defaults to
`0` for fresh request reads; a positive duration opts into bounded caching.
The poll interval is independent of request TTL; reconciliation bypasses TTL.

Existing Gateways remain compatible with `activeHCV.enabled: false` (the
chart default); no inventory RPC is called in that mode. Opting in requires
the companion OpenShell inventory extension, which is still local and is not
claimed to be supported by upstream Gateway releases.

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
never handles managed values or file readers.

Cold discovery performs one controlled generation publication. Successful
publication state is separate from request caching; unchanged values are read
fresh without repeated publications. Generation metadata is random and
nonsecret; no resolved values enter provider updates. Gateway acceptance does
not prove supervisor application. Deny/not-found/authentication failures evict
cached values. Transient failures do not extend cache freshness. Polling and
control-plane outages leave a detection window; immediate runtime revocation
is not guaranteed.

`broker.staleIfError` defaults to `0s`. A positive window requires a positive
request TTL and permits ordinary requests to use an existing scoped value only
after an actual transient read failure, until original fetch time + TTL + window.
It never advances freshness. Authentication, permission, missing-value and
non-transient failures fail closed. Background and PKJWT reads always bypass
this fallback. This does not promise immediate runtime revocation.

Policy-only Broker active HCV and PKJWT Vault inputs use the explicitly selected
workspace role's Vault ACLs rather than `vault.allowedPrefixes`. Configure each
role for its exact KV data paths: a Vault KV path grant includes all fields in
that object. Exact Broker mappings still restrict fields. Legacy/static/files
and mapping-mode signing/active reads retain their prefix or file constraints.
Unknown workspaces have no default identity fallback. PKJWT input and active
watcher reads remain force-fresh; explicit Vault denials cannot use stale values.
