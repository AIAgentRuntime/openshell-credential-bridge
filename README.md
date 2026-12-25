# OpenShell Credential Bridge

Give OpenShell the **location** of a password in HashiCorp Vault. When an application needs it, OpenShell Gateway asks the Bridge (OCB) to read it using the workspace's identity.

| I want to… | Start here |
| --- | --- |
| Run an isolated acceptance check | [Use the Broker test matrix](docs/policy-lab.md) |
| Use a Vault field in my application | [Set one provider credential](docs/workspace-broker.md) |
| Understand Vault rotation and sandbox delivery | [Read the refresh limits](#refresh-and-official-openshell-compatibility) |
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

### Refresh and official OpenShell compatibility

Bridge uses unmodified official OpenShell v0.1.11 protocol sources, pinned to
`2b03ec2d43c574ebe8df85426ddb7ceb98fc50c2`. The source hashes and generation
toolchain are recorded in [proto/UPSTREAM](proto/UPSTREAM). No custom inventory
RPC or companion Gateway build is required or called.

- `broker.requestTTL` (default `0s`, max 24h) controls ordinary HCV request caching.
  Zero always reads Vault. A hit lasts only until fetch time + TTL. At expiry,
  Bridge reads Vault; unchanged data advances the successful fetch time, changed
  data replaces the value. Any failed expired read returns an error, never stale data.
- `broker.checkInterval` (default `0s`, or `1s`–`24h`) enables observation-triggered
  HCV reconciliation through official metadata APIs. It requires the authenticated
  local Gateway client and native `credentials[].stable_placeholder: true` on
  static HCV keys. No additional source annotation or cadence is required.
- ProviderProfile `credentials[].refresh.refresh_before` (default `60s`) remains
  the PKJWT access-token refresh lead. A valid token outside its lead window does
  not read the signing key. When due, Bridge fetches the key fresh and exchanges
  a new token, then publishes metadata using existing official Gateway APIs.

Ordinary request TTL needs no Gateway client. With checks disabled, a later
Resolve can observe a Vault rotation but does not notify an already-running
sandbox. With checks enabled, Bridge records only complete successful ordinary
HCV Resolve batches, verifies the current logical Provider/Profile opt-in, and
strictly reads each observed source using its workspace Broker. All observed ordinary HCV credentials for one Provider must complete their fresh checks and cache warming before one metadata CAS can publish that successful snapshot. A failed or invalidated sibling prevents publication of the partial snapshot; unchanged siblings are confirmed together, and uncertain retries keep the saved snapshot UUID/RV/generation. A changed value
causes a CAS update containing only a random non-secret config marker. Gateway
then resolves its own current committed credentials. No old reference, value or
expiry is sent back. Normal Resolve never advances the publication baseline;
unchanged values do not repeatedly publish, and failed reads never publish.

This is a **single local Gateway/Bridge pair** mechanism, not a hidden-handle
inventory. Fresh reads warm the same workspace cache used by that Gateway, so
positive request TTL remains useful. A remote target, load balancing or multiple
active pairs can retain peer caches; sharing PostgreSQL does not solve that.
Public metadata redacts handles: a retained historical observation may cause an
extra authorized read/nudge or miss an unknown current source. It cannot restore
an old credential through the metadata-only update. Store/Delete, local object
version and owner/profile/key checks retire known invalid observations. Provider
UID is checked before/after mutation; official name/RV CAS cannot atomically
exclude a delete/recreate ABA between the final read and server admission, so a
same-name replacement with a coincident RV could receive a harmless marker nudge.
Do not treat hints as authoritative current-binding or revocation evidence.

The observation index and complete Provider listings have no entry-count admission limit. Known lifecycle invalidation and complete-list owner removal still clean up observations; memory grows with the live observed bindings and pending snapshots, so this is not a fixed memory bound.

An empty observation index uses at most one accepted cold marker per Provider
UID/profile contract to ask Gateway to resolve normally. Failed cold delivery
recovers through official Gateway rebuild/backoff; no-target providers may wait
until a normal bootstrap Resolve. After restart there is no installed baseline,
so the first successful fresh observation may conservatively nudge once. Partial
metadata listings never prune or mutate. Pending retries keep their original
UUID, generation and CAS revision; obsolete intents are discarded.

Set `stable_placeholder: true` **before starting the sandbox process**. Enabling
it later does not rewrite the process's old placeholder: controlled relaunch is
required. CredentialRuntime/Supervisor, not POSIX environment mutation, updates
the stable resolution. Static managed/inline keys may receive the one cold
logical opt-in nudge but never enter the HCV polling index. PKJWT and other
refresh-owned keys are excluded from HCV checks. PKJWT retains its separate
CredentialRuntime/external-driver and mTLS prerequisites. Acceptance is not
Supervisor application; use delivery receipts separately. See the
[values](charts/openshell-credential-bridge/examples/hcv-refresh-values.yaml) and
[native Profile](charts/openshell-credential-bridge/examples/hcv-refresh-profile.yaml).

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
and rejected. `broker.checkInterval: 0s` or omission disables the optional checks. Gateway acceptance still does not prove sandbox application;
already-installed values are not stripped by Bridge when a future read fails.

All HCV reads, including ordinary references and PKJWT signing
inputs, use the explicit workspace Broker role's Vault ACLs. A KV document/path
grant includes all sibling fields in that object. Field selectors and transforms
choose data; they are not Bridge authorization rules. Unknown workspaces have
no default, system, static-role or ambient identity fallback.

Planned Bridge-only `SIGTERM` uses a bounded best-effort handoff when PKJWT is
enabled. New background Gateway mutations are fenced; already-issued mutations
may finish while ordinary UDS resolution stays available. If a targeted delivery
was accepted recently (or its outcome is uncertain), Bridge retains only the
remaining part of an internal 10-second delivery opportunity, bounded by known
token expiry and a total 15-second shutdown budget. An idle process or an update
older than that window exits promptly. SIGINT can abort the wait. Existing gRPC
in-flight draining remains bounded separately. No readiness/status RPC is used,
no credential is exported or persisted, and no public configuration is added.

This improves planned restart timing with stock v0.1.11 polling; elapsed time and
RPC completion are **not APPLIED evidence**. It cannot guarantee uninterrupted
availability under slower/custom delivery, pending external mutations, SIGKILL,
OOM, restart backoff, repeated restarts or downtime beyond installed-token expiry.
A failed native environment fetch still revokes static credentials by its normal
fail-closed rules. Token expiry and workspace/owner/Vault authorization stay strict;
ordinary HCV startup and refresh semantics are unchanged.

This is a breaking HCV configuration change. Read prefixes, field mappings,
static role maps/projected Vault login tokens, files-backed HCV, mapping-driven
VaultInject and the mapping management API/CLI have been removed. Old config
keys are rejected; there are no compatibility aliases or replacement locator
schemes. Every `hcv:` locator requires a live configured Broker identity.
Independently existing non-HCV managed/bootstrap storage remains available with
`storage.allowManaged: true`, including when Broker is disabled.
