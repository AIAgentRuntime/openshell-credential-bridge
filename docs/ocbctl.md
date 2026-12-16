# Managing tenants with ocbctl

`ocbctl` is a small command-line tool for the Bridge tenant mapping API. It
ships in the same image as the driver, at `/ocbctl`, so you can manage tenant
configuration **inside the running container** without installing curl or any
other tool.

> **Do I need this?** Only for registration-based installations that enable
> the management API (`tenant.admin.existingSecret`). If you use
> `tenant.workspaces`, configuration comes from Helm and the management port
> stays closed — you do not need ocbctl. See
> [Do I need the tenant API?](tenant-api-testing.md).

## Run it inside the pod

The management API listens on `127.0.0.1:9092` inside the pod, so run ocbctl
in the pod itself. The Bridge sidecar container is named `credential-bridge`:

```sh
# Find the Gateway pod.
kubectl -n GATEWAY_NAMESPACE get pods

# Show the configured tenants (tokens redacted).
kubectl -n GATEWAY_NAMESPACE exec GATEWAY_POD -c credential-bridge -- \
  /ocbctl get tenants

# Show current in-memory values.
kubectl -n GATEWAY_NAMESPACE exec GATEWAY_POD -c credential-bridge -- \
  /ocbctl get values
```

`-c credential-bridge` matters: the pod also runs the Gateway container, and
kubectl needs the container name to pick the right one.

## Commands

```text
ocbctl get tenants              show configured tenants (tokens redacted)
ocbctl get values               show current in-memory values
ocbctl put tenants [-f FILE]    replace the full tenant list
ocbctl put tenant NS [-f FILE]  replace one tenant mapping set (broker mode)
ocbctl delete tenant NS         remove one tenant and drop its values
ocbctl help                     show help
```

Flags can go before or after the command:

| Flag | Meaning |
| --- | --- |
| `--server URL` | Management API base URL. Default `http://127.0.0.1:9092`, which is correct inside the pod. |
| `--token-file FILE` | File holding the bearer token. See below. |
| `-f FILE` | JSON body file for `put`. Use `-f -`, or leave it out, to read stdin. |

Exit status: `0` success, `1` request or file error, `2` usage error.

## The token

Every management API request needs `Authorization: Bearer <token>`. ocbctl
reads the token from a file and never prints it:

1. `--token-file FILE`, if you pass it;
2. otherwise `$OCB_TOKEN_FILE`;
3. otherwise `/etc/credentials-admin/token` when that file exists — the path
   where the Helm chart mounts the admin token Secret inside the pod.

So inside the pod you usually pass no token flags at all. Outside the pod,
point it at a copy of the token:

```sh
ocbctl get tenants --server http://127.0.0.1:9092 --token-file ./admin-token
```

The token file may contain trailing newlines or spaces; they are ignored.

## Replace the tenant list

`put tenants` replaces the whole list in one call. Write the JSON array to a
file first — it is sent exactly as written, so formatting and field order are
preserved. From your laptop, pipe it into the pod:

```sh
kubectl -n GATEWAY_NAMESPACE exec -i GATEWAY_POD -c credential-bridge -- \
  /ocbctl put tenants < tenants.json
```

Or copy a file in and run it there:

```sh
kubectl -n GATEWAY_NAMESPACE cp tenants.json GATEWAY_POD:/tmp/tenants.json \
  -c credential-bridge
kubectl -n GATEWAY_NAMESPACE exec GATEWAY_POD -c credential-bridge -- \
  /ocbctl put tenants -f /tmp/tenants.json
```

A successful call prints `tenant list replaced` and exits `0`. The server
validates the JSON and the mappings; a bad file is rejected with the server's
reason, for example:

```text
ocbctl: PUT /api/v1/tenants: 400 Bad Request: tenant 0: mapping 0: invalid tenant mapping: rotation "60" is not a positive duration
```

## Update or remove one tenant

```sh
# Replace one tenant's mapping set (single-tenant file, same shape as one
# array entry). Only available when the broker is enabled.
ocbctl put tenant t-00000-os-rt2 -f tenant.json

# Remove one tenant: identity revoked, values dropped.
ocbctl delete tenant t-00000-os-rt2
```

`put tenant NS` targets the workspace-scoped route
`PUT /api/v1/tenants/{namespace}`. It exists only in broker (registration)
mode and answers `404` otherwise. With a workspace bearer token (the per-
workspace onboarding tokens mounted at `/etc/ocb-workspaces`) you can update
that workspace's own mappings:

```sh
ocbctl put tenant my-workspace -f workspace.json \
  --token-file /etc/ocb-workspaces/my-workspace
```

A workspace token must include field mappings; it cannot grant itself another
service account or role.

## Verify after a change

```sh
kubectl -n GATEWAY_NAMESPACE exec GATEWAY_POD -c credential-bridge -- \
  /ocbctl get tenants
```

The output never contains `token` fields. To confirm values actually rotate,
compare `get values` before and after a Vault change — see the
[vault inject walkthrough](use-case-vault-inject.md) for the full loop.