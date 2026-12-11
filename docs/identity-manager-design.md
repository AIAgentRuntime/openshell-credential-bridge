# Identity Manager design (proposal)

Status: **phases 1–3 implemented** on `feat/identity-manager`; phase 4
(Driver consumption via `IdentityFor`) and the future extensions remain
proposal. Decisions taken for the open questions:

1. Foreign SA JWTs are **encrypted at rest** with the KEK: the persisted
   tenant config is sealed via `crypto.Codec` (`SetSealer`); a wrong KEK
   fails closed and plaintext is never written when a sealer is installed.
2. `MaxIdentities = 256` as a package constant (parity with
   `maxWorkspaceRoles`); config knob deferred until a deployment needs it.
3. `DELETE /api/v1/tenants/{namespace}` **is** in the first cut: it removes
   the config, revokes the tenant identity and drops its cached values.

Deviation from the proposal below: identity Specs for API-onboarded tenants
are **derived** from the persisted `bridge.tenant-mapping` config rather than
stored as separate `bridge.identity-spec` objects — one source of truth, no
second reconciliation path. Separate Spec objects arrive with phase 4 if
needed.

## Why

The current architecture scores well on the Gateway integration, the Vault
identity boundary and the credential driver, but three areas strain as the
Bridge grows: dynamic multi-tenancy, secret hygiene, and enterprise
operations (Vault Enterprise namespaces, multiple Kubernetes clusters,
multiple Vault clusters, more auth methods).

Today, identity concerns are spread across four places:

| Concern | Where it lives now | Problem |
| --- | --- | --- |
| workspace → Vault role | `vault.auth.roles` in config + `byRole`/`workspaceResolvers`/`identityCaches` wiring in `cmd/driver/main.go` | Static; every new dimension (namespace, cluster, auth) adds another map and another wiring branch |
| per-tenant Vault clients | `internal/tenants` builds clients ad hoc through a `readerFor` closure | No shared lifecycle with the role clients; duplicate token/renewal state; clients are untracked goroutine fodder |
| Vault namespace | `vault.namespace` — one process-wide value stamped into every client (`sdk.SetNamespace`) | Two tenants in different Enterprise namespaces cannot coexist |
| foreign SA tokens | `config.Auth.Token` (`yaml:"-"`) set programmatically by the tenants package | A field that exists only to be bypassed; awkward to extend, hard to audit |

Each new requirement (Enterprise namespace A for tenant X, a second
Kubernetes cluster, AppRole auth) currently means touching all four places.
That is the complexity the Credential Driver should never absorb.

## Goal

One core abstraction — the **Identity Manager** — owns everything about
"authenticate to Vault as someone and read as them". The Credential Driver
and the tenant Secret Provider become two consumers of it.

```
                Identity Manager
                       |
           +-----------+-----------+
           |                       |
     Credential Driver       Secret Provider
           |                       |
      hcv: Resolve           runtime mappings
           |                       |
           +-----------+-----------+
                       |
                    Vault(s)
```

Non-goals (explicitly out of scope):

- Changing the Gateway protocol, handle semantics or storage layout.
- Changing what Vault enforces; the Manager never weakens role/policy checks.
- Supporting multiple *active* Gateway replicas (still one, as today).

## Core abstractions

### Identity Spec — declarative, stored, reconciled

```go
// internal/identity
type Spec struct {
    ID      string // stable: e.g. "ws:tenant-a", "ns:t-50933-rt-1"
    Source  Source // Config | API — where it was declared
    Vault   VaultTarget
    Auth    AuthSpec
}

type VaultTarget struct {
    Address   string // per-identity: a second Vault cluster is just another Spec
    Namespace string // Enterprise namespace; empty = default
    CAFile    string // empty = system roots
}

type AuthSpec struct {
    Method  string // "kubernetes" (today); future: "tokenFile", "appRole"
    Mount   string
    Role    string
    // Exactly one token source:
    ProjectedJWT string // the Bridge's own projected token (default)
    ForeignJWT   string // another namespace's SA JWT; API-delivered only
}
```

Specs are persisted in the credential store (object type
`bridge.identity-spec`, same conditional-write pattern as
`bridge.tenant-mapping`). The store is the source of truth across restarts.

### Identity — a live, bounded Vault persona

```go
type Identity interface {
    Read(ctx context.Context, mount, path string) (map[string]any, error)
    Revoke(ctx context.Context) error // best-effort Vault token revoke
    State() IdentityState             // Authenticated / Degraded / Revoked
    Stats() CacheStats
}
```

An Identity wraps exactly what today's `vault.Client` + `cache.Resolver` +
token lifecycle already do, but as a *managed object*:

- **Deduplication**: identical `(address, namespace, role, auth)` Specs share
  one underlying session, refcounted. The `byRole` map in `main.go` becomes
  this, generalized.
- **Namespace is per-identity**, not process-wide.
- **Bounded**: `maxIdentities` (config, default 256 — matching today's
  `maxWorkspaceRoles`) caps live sessions; excess onboard attempts fail
  closed.
- **Lifecycle hooks**: on Revoke, cached values for that identity are dropped
  immediately (today, a removed workspace's cache lingers until TTL).

### IdentityManager

```go
type Manager interface {
    Ensure(ctx context.Context, spec Spec) (Identity, error) // idempotent, dedups
    Revoke(ctx context.Context, id string) error
    Get(id string) (Identity, bool)
    List() []Spec
    Events() <-chan Event // for metrics/audit; no secret material
}
```

`cmd/driver/main.go` shrinks to: load config Specs → `Ensure` each → hand the
Manager to the Driver and the Secret Provider. The per-role client loops,
per-workspace resolver maps and the tenants `readerFor` closure all collapse
into `Ensure`.

## How the subsystems use it

### Credential Driver (unchanged surface)

`driver.Options` gains `IdentityFor(workspace string) (backend.Reader, bool)`
instead of `Resolvers map[string]Resolver` + `WorkspacePrefixes`. Resolution:

1. workspace onboarded via API → its identity Spec
2. else `vault.auth.roles` config Spec
3. else the fallback identity

Authorization layers (global allowlist, onboarded-prefix confinement) stay
exactly as implemented; they are policy, not identity.

### Secret Provider (the tenants package, renamed)

Tenant mappings stop owning Vault clients. A mapping references an identity:

```json
{"namespace": "t-50933-rt-1", "identity": "ns:t-50933-rt-1", "mapping": [...]}
```

Onboarding (`PUT /api/v1/tenants`) becomes: validate → `Ensure` identity Spec
→ persist mapping → start rotation refreshers that read through the Identity.
`PUT` of a removed namespace → `Revoke` its identity and drop its cache.

The `config.Auth.Token` (`yaml:"-"`) field disappears: foreign SA JWTs live
only inside an API-delivered `AuthSpec.ForeignJWT`.

## Workspace identity lifecycle

```
onboard (API PUT)      running                 offboard (PUT without ns / DELETE)
     │                    │                            │
  validate Spec      reads via Identity            Revoke: token revoke,
  Ensure(identity)   rotation refreshers           cache drop, goroutines stop
  persist mappings   State() observable            persisted Specs removed
     │                    │                            │
     └──── restart: store is source of truth; Ensure() rebuilds, re-logins ────┘
```

Restart reconciliation already half-exists (tenant config reload); it
generalizes to Specs. A Spec whose Vault login fails enters `Degraded` and
retries with the existing backoff — identical to today's `failFast: false`
behavior, now per identity instead of per process.

## Enterprise & multi-cluster isolation

Everything that is today a single process-wide value becomes a Spec field:

| Dimension | Today | With Identity Manager |
| --- | --- | --- |
| Vault Enterprise namespace | `vault.namespace` (global) | `VaultTarget.Namespace` per identity |
| Vault cluster | `vault.address` (global) | `VaultTarget.Address` per identity |
| CA bundle | `vault.tls.caFile` (global) | `VaultTarget.CAFile` per identity |
| Kubernetes cluster | implicit (projected JWT) | `AuthSpec` variants; foreign-cluster tokens arrive via API Spec |
| Auth method | kubernetes only | `AuthSpec.Method` dispatch |

No Credential Driver change for any of these — that is the point.

## Secret hygiene (what the abstraction buys)

- Tokens are reachable only through `Identity`; no package can `SetToken` on a
  shared client anymore (today `vault.Client` state is shared per role).
- Redaction rules stay centralized: Identity logs never include JWTs, tokens,
  paths or values (existing guarantee, unchanged).
- `Revoke` gives operators a real kill switch per tenant, with cache eviction.
- Identity `Events` feed metrics/audit without exposing secret material.

## Migration plan (each phase shippable alone)

1. **Extract** `internal/identity` — ✅ done: `Manager`/`Identity` own client
   creation, dedup, bounded sessions, revocation; `vault.auth.roles` wired
   through `Ensure`/`Get`; existing vault/cache/driver tests untouched.
2. **Namespace per identity** — ✅ done: `Spec.Namespace` is per identity;
   `vault.namespace` is only the default for config-sourced Specs.
3. **Secret Provider on Manager** — ✅ done: tenants package consumes an
   `Ensurer`; onboarding Ensures `ns:<namespace>` identities, Replace/Remove
   Revoke removed ones; `config.Auth.Token` deleted in favor of
   `vault.WithServiceAccountJWT` supplied from the identity Spec.
4. **Driver consumption** — pending: `IdentityFor(workspace)` replacing
   `Resolvers` + the `idEnsurer` adapter; `cmd/driver/main.go` shrinks.
5. **Extensions** (future, no redesign): tokenFile/appRole auth, second
   cluster, namespace-heavy Enterprise layouts.

## Open questions for reviewers

1. Should API-delivered `ForeignJWT` be stored in the credential store
   (encrypted by the KEK like managed credentials) or kept memory-only and
   re-supplied after restart? Storage survives restarts but puts long-lived
   SA JWTs in the DB; memory-only forces re-onboarding.
2. Default `maxIdentities`: 256 (parity with `maxWorkspaceRoles`) enough for
   the per-runtime-namespace model, or should it scale with workspaces?
3. Should `Revoke` be exposed on the management API (`DELETE
   /api/v1/tenants/{namespace}`) in the first cut, or is full-replace `PUT`
   sufficient initially?

## Testing strategy

- Phase 1: existing vault/cache/driver suites run unchanged against the new
  wiring (contract preservation).
- Phase 2: integration test with two Enterprise-style namespaces served by
  the fake Vault (path-echo proves namespace header per identity).
- Phase 3: onboarding API tests extend
  `tests/workspace_prefix_test.go`: onboard → values; offboard → identity
  revoked, cache dropped, next resolve denied.
- Phase 4: driver suites switch to `IdentityFor` fakes.