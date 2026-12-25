# Workspace identities and token lifetime

The identity manager keeps each workspace's Vault session separate. The [Helm configuration](../charts/openshell-credential-bridge/examples/workspace-policy-values.yaml) is the source of the approved identities. OCB builds the lookup table in memory at startup.

## Which account does what?

| Identity | Job |
| --- | --- |
| Gateway Pod service account | Calls the Kubernetes TokenRequest API for a named workspace account |
| Workspace service account | Identifies the workload that is allowed to sign in to Vault |
| Vault Kubernetes login role | Checks the workspace account, namespace and audience and attaches Vault policies |
| Vault reviewer account | Allows Vault to validate a Kubernetes token through TokenReview |

For example, two namespaces can each contain an account named `vault-sa`. Their namespace and account pairs are distinct. The role for A must trust only A's account. The Bridge never falls back to the Gateway account for a missing workspace.

## When do credentials change?

- **Kubernetes login token.** The [token client](../internal/kubejwt/kubejwt.go) reads the Gateway Pod's current projected token on each login and requests a workspace token for one audience. It requests 900 seconds. Kubernetes decides the actual lifetime.
- **Vault session.** The [Vault client](../internal/vault/client.go) schedules a new broker login after about two thirds of the Vault token lifetime or ten minutes, whichever is earlier. This rechecks delegated Kubernetes permissions. The Bridge can reuse the current session for multiple reads.
- **KV value.** Request TTL defaults to zero. Positive `broker.requestTTL` enables per-workspace caching with no default entry-count limit; expired entries require a successful Vault read, and failures never return stale data. Authentication, permission and other hard failures evict/fail closed. Due PKJWT reads always bypass request TTL. Hits do not extend retention. An expiry-ordered queue and one timer per nonempty cache reclaim expired fields even while idle, without scanning all live entries on requests. Broker replacement or shutdown releases the retired cache. Memory scales with the distinct fields and value bytes fetched within the TTL window; there is no default byte limit. The internal cache API still supports an explicit positive LRU entry limit.
- **Workspace binding.** Update Helm values and roll out the Gateway using the [upgrade steps](../charts/openshell-credential-bridge/README.md#add-or-remove-a-workspace). Removing the entry prevents further resolution through that workspace after rollout.

## Revoke access

Block new requests in Gateway. Ask the Vault team to remove document access and revoke relevant live sessions if access must end immediately. Remove the delegated RoleBinding and the workspace entry, deploy the change, and test a fresh request. Removing only the RoleBinding may leave a valid Vault session usable until the next login or expiry. With a positive `broker.requestTTL`, a previously authorized field can remain in memory until its fixed deadline. Account for the [cache and delivery limits](refresh.md#delivery-limits) when planning revocation.

Rotate any value already delivered to an application if necessary. Revocation cannot erase a password that a process has already received.

For implementation details, see the [identity manager](../internal/identity/identity.go), [workspace resolver](../internal/tenants/broker.go) and [request routing](../internal/driver/driver.go).
