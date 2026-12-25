# Credential refresh and delivery

Bridge uses unmodified official OpenShell v0.1.11 protocol sources, pinned to
`2b03ec2d43c574ebe8df85426ddb7ceb98fc50c2`. The source hashes and generation
toolchain are recorded in [proto/UPSTREAM](../proto/UPSTREAM). No custom inventory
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

## How the Bridge tracks ordinary HCV changes

With checks disabled, the next Resolve can see a rotation after the cache expires.
A running sandbox receives no background notification.

With checks enabled, Bridge records successful ordinary HCV batches. If a Store
or Delete overlaps a Resolve, Bridge registers each observation whose stored
owner and version still match. Rebinding one handle preserves refresh for the
other credentials in the successful batch. If storage is temporarily unavailable
during this check, Resolve returns `Unavailable` so Gateway can retry the batch.

Before each check, Bridge compares the observed keys with the current Provider
and the eligible Profile keys. OpenShell redacts credential values but preserves
key names. Removing a key from a Provider retires its observation even if the
Profile still allows it. If a concurrent Resolve observes a key absent from
the snapshot, Bridge waits for fresh metadata before retiring that observation.
It continues checking the eligible keys in the meantime.

Bridge reads every remaining observed source fresh and warms the workspace
cache. If any read fails or the snapshot changes, Bridge skips publication.
When a value changes, one compare-and-swap (CAS) update sends a random,
non-secret marker for the Provider. Gateway resolves its own current credentials.
The marker contains no value, reference or expiry. If a successful Resolve
returns a different value from the one targeted by the latest marker, Bridge
checks the source again and publishes a correction, even if the source has
returned to its earlier value. Matching reads do not trigger another update.

## Delivery limits

Use **one local Gateway/Bridge pair**. Each process maintains its own cache.
A remote target or another replica can still have an older value, even with
shared PostgreSQL. Cache hits can serve previously authorized values until
their deadline if the Bridge has not observed a hard denial. A failed read
cannot erase a value already delivered to an application.

### What the Bridge can observe

Gateway hides credential handles. If a Provider replaces a reference under
the same key, the Bridge may read the old source or miss the new source until
Gateway resolves it. A marker cannot restore the old reference. Store, Delete,
version checks and owner checks retire known obsolete observations. A partial
Provider listing never triggers cleanup or publication.

The Bridge checks the Provider UID before and after updates. The Gateway CAS
uses the name and resource version. If a Provider is deleted and recreated
under the same name with a matching version during that window, the replacement
could receive a non-secret marker.

The request cache has no default entry or byte limit. Budget memory for the
distinct fields and values fetched within the TTL window. Also allow for
Provider listings, live observations and pending snapshots.

### Startup and retries

With no observations, the Bridge can publish one accepted initialization
marker per Provider UID and Profile configuration. Gateway retries failed
deliveries. Providers with no targets may wait until a normal sandbox startup.
After restart, the first fresh observation can trigger a second update to
establish the baseline. Retries of an uncertain update keep the original
request UUID, generation and resource version. Obsolete updates are discarded.

### Running sandboxes

Set `stable_placeholder: true` **before launching the sandbox process**.
Relaunch existing processes to replace old placeholders. CredentialRuntime
and Supervisor handle delivery. Check delivery receipts to verify application
after Gateway accepts an update.

Managed or inline keys can receive an initialization marker but never enter
the HCV polling index. Credentials with their own refresh or token grants,
including PKJWT, are excluded from ordinary HCV checks. See the
[Helm values](../charts/openshell-credential-bridge/examples/hcv-refresh-values.yaml)
and [ProviderProfile](../charts/openshell-credential-bridge/examples/hcv-refresh-profile.yaml).

## Private-key JWT scheduling

PKJWT requires Gateway CredentialRuntime, the external driver and client mTLS.
The Bridge uses the issuer's bounded positive `expires_in` for opaque tokens
and JWTs. It never infers expiry from an unsigned payload. If the configured
lead covers the entire lifetime, the scheduler uses half the lifetime.

Token deadlines and bounded retries run independently of Provider discovery,
which runs every 60 seconds. Registered bindings can mint missing or expired
tokens on demand. Key rotation takes effect at the next due exchange. A failed
exchange preserves a valid token only until its original expiry. Publication
retries reuse a still-valid minted token. Successful discovery retires bindings
whose Profile contract changed. Replicas do not coordinate token minting.

## Planned shutdown

Planned Bridge-only `SIGTERM` uses a bounded best-effort handoff when PKJWT is
enabled. The Bridge blocks new Gateway updates. Already-issued updates
may finish while ordinary UDS resolution stays available. If a targeted delivery
was accepted recently (or its outcome is uncertain), Bridge retains only the
remaining part of an internal 10-second delivery opportunity, bounded by known
token expiry and a total 15-second shutdown budget. An idle process or an update
older than that window exits promptly. SIGINT can abort the wait. Existing gRPC
in-flight draining remains bounded separately. No readiness/status RPC is used,
no credential is exported or persisted, and no public configuration is added.

With stock v0.1.11 polling, elapsed time and RPC completion alone cannot
confirm Supervisor application. It cannot guarantee uninterrupted
availability under slower/custom delivery, pending external mutations, SIGKILL,
OOM, restart backoff, repeated restarts or downtime beyond installed-token expiry.
A failed native environment fetch still revokes static credentials by its normal
fail-closed rules. Token expiry and workspace/owner/Vault authorization stay strict.
Ordinary HCV startup and refresh semantics are unchanged.
