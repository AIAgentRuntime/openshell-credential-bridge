# How the workspace broker works

The [Helm guide](../charts/openshell-credential-bridge/README.md) uses one Gateway and one Bridge in the same Pod. A workspace tells the Bridge **who** is requesting a credential. A provider reference tells it **what** to read. A Vault policy decides whether that identity can read the document.

## Example request

A user in `t-00000-os-1-rt` saves `hcv:secret/data/finance/prod/mysql#password` in an OpenShell provider. Gateway authenticates the request and selects the workspace. OCB checks the reference syntax and workspace binding, records the reference and gives Gateway an opaque handle. A handle is an identifier used to find that record later.

```mermaid
sequenceDiagram
    participant G as OpenShell Gateway
    participant B as Bridge sidecar
    participant K as Kubernetes API
    participant V as Vault
    G->>B: Resolve the handle for this workspace
    B->>B: Check ownership and look up workspace identity
    opt A new Vault session is needed
        B->>K: Request a temporary token for the approved service account
        K-->>B: Short-lived signed token
        B->>V: Sign in with the token and the approved role
        V-->>B: Workspace session
    end
    B->>V: Read the KV v2 document
    alt Vault allows the read
        V-->>B: Document
        B-->>G: Requested field only
    else Vault denies the read
        V-->>B: HTTP 403
        B-->>G: PermissionDenied
    end
```

Gateway and the Bridge communicate over a private Unix socket. There is no user-facing Bridge management listener in this setup. The request cannot override the platform's service account or role. The driver rejects missing or unknown workspaces. It groups multi-workspace reads by identity and rechecks the owner of each handle.

## What lives where?

| Information | Location | After a Bridge restart |
| --- | --- | --- |
| Workspace, service account and Vault role | Helm values rendered into a ConfigMap and loaded into memory | Loaded again from the deployed configuration |
| Temporary service account token and Vault session | Used by the Bridge in memory | A new login obtains fresh credentials |
| Returned password or API key | Held briefly in process memory during a read | The next resolution reads Vault again |
| Provider and opaque handle | Gateway database | Retained when Gateway storage persists |
| Handle ownership and reference records | Bridge SQLite volume by default, or PostgreSQL | Existing references still work with the matching store and encryption key |
| Store encryption key | Kubernetes Secret mounted into the Bridge | Reuse the same Secret |

The broker defaults to fresh Gateway requests (`broker.requestTTL: 0s`). Reusing a valid Vault session saves a login. Opt-in positive request TTL can reuse a scoped value until its successful fetch time plus TTL; cache hits do not extend this deadline. There is no default entry-count limit. Idle expired entries are reclaimed by a timer and an expiry-ordered queue, rather than a full scan on each request. Memory therefore grows with distinct fields and their value sizes within the TTL window, so choose TTL and process memory budgets accordingly. Expired reads require a successful new Vault fetch and never serve stale data on error. Due PKJWT reads bypass request TTL. A fresh read can observe rotation. Applications that already received credentials may need their own refresh or restart.

The driver also has an in-memory storage option for local tests. It loses handle records on restart. The Helm chart supports SQLite and PostgreSQL. The [retained lab](policy-lab.md) uses persistent SQLite.

## Security boundaries

- Only trust workspace identities from the authenticated Gateway. Protect access to its Pod, service account and socket. A compromised Gateway Pod can request tokens for every account delegated to it. Use separate Gateways for stronger isolation.
- Bind each Vault role to its exact Kubernetes account, namespace and audience. Grant access at document level. A workspace with read access to a document can request any supported field in that document.
- Use one active Gateway replica with a dedicated Bridge store. Keep the Gateway database separate. Back up the store and its matching encryption key securely. A missing key or incompatible database prevents normal startup.
- Do not store a password as an ordinary managed credential when you intend to use Vault. Supply an `hcv:` reference. Keep credentials, complete references, requests and responses out of logs.

See [identity lifecycle](identity-manager-design.md), [test coverage](broker-acceptance.md) and [other deployment modes](advanced.md).
