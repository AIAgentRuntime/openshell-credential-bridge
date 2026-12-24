# Use a Vault field in OpenShell

You need access to an OpenShell workspace that the platform team has already connected to Vault. If you are setting up the platform, start with the [Helm guide](../charts/openshell-credential-bridge/README.md).

## 1. Ask for the location of the secret

Ask the owner of the secret for the **KV v2 API path** and the **field name**. You do not need the password itself. This example uses the following information.

| Item | Example | Where it comes from |
| --- | --- | --- |
| Workspace | `t-00000-os-1-rt` | Your OpenShell account |
| API path | `/v1/secret/data/finance/prod/mysql` | Your Vault team |
| Field | `password` | A top-level string in the Vault document |
| Credential name | `DB_PASSWORD` | The provider profile used by your application |

The workspace can be named differently from the document. Vault controls which documents each workspace can read.

## 2. Build the reference

Replace the leading `/v1/` with `hcv:`, keep `data/` and append `#` followed by the field name.

```text
hcv:secret/data/finance/prod/mysql#password
```

Here is a second example for a company that uses the mount `global/kv`.

| API path | Field | Reference |
| --- | --- | --- |
| `/v1/global/kv/data/tenant-1/secret/svc.admin.x` | `username` | `hcv:global/kv/data/tenant-1/secret/svc.admin.x#username` |

If you have a link to the Vault web interface, ask for the API path. A browser URL may include extra segments. [Learn how to identify the mount](enterprise-hcv-tenancy.md#read-a-vault-path).

### Optional field transforms

Use `hcv:secret/kv/data/mydata#api_key` to read the original string. To decode a Base64 value, add a Go template pipeline after the `#` when
you create the provider.

```sh
--credential 'LLMKEY=hcv:secret/kv/data/mydata#{{ .Data.data.api_key | base64Decode }}'
```

Each template reads one field and applies up to eight filters in order. OCB checks access to `api_key`, runs the filters, and gives the text to
Gateway when it requests the credential. The selected workspace Vault role
authorizes the document, including its sibling fields.

The template must start with one field. Usually this is `.Data.data.field`.
If the field name has characters such as `-`, start with `index` instead:

```text
{{ index .Data.data "my-key" | upper }}
```

OCB rejects a template with more than 8 filters, an unknown filter, or a
template block such as `{{ if }}` or `{{ range }}` when you save the
credential. The functions `secret`, `file` and `env` are not available. No
other functions are allowed.

| Filter | What it does |
| --- | --- |
| `base64Decode` | Decode standard Base64. Padding is required. |
| `base64URLDecode` | Decode URL-safe Base64. Padding may be missing. |
| `base64Encode` | Encode the text as standard Base64. |
| `hexDecode` | Decode hexadecimal text. |
| `hexEncode` | Encode the text as hexadecimal. |
| `trimSpace` | Remove spaces, tabs and line breaks at both ends. |
| `upper` | Change letters to upper case. |
| `lower` | Change letters to lower case. |
| `replace "old" "new"` | Replace every match of `old` with `new`. `old` cannot be empty. |
| `toJSON` | Quote the text as a JSON string. |
| `compactJSON` | Compact JSON text into one line. |

The shorter forms `#base64(key)`, `#base64url(key)`, `#hex(key)` and
`#json(key)` still work. They correspond to `base64Decode`, `base64URLDecode`,
`hexDecode` and `compactJSON`, respectively.

The complete reference can contain up to 4096 bytes. The template input and
each filter result must be nonempty UTF-8 without NUL bytes and fit in 1 MiB. A value that breaks a rule fails resolution
for the whole batch.

OCB returns text to Gateway. It does not create a file in the sandbox.

If the Vault field already starts with `-----BEGIN CERTIFICATE-----`, use the
plain field. Add a `base64Decode` filter only if the **entire PEM file**,
including the header and footer, was Base64-encoded. OCB preserves the decoded
line breaks.

## 3. Save it in your provider

Select the intended workspace in OpenShell. Open the provider that your application uses. For a form with separate name and value boxes, enter the following.

| Box | Enter |
| --- | --- |
| Credential name | `DB_PASSWORD` |
| Credential value | `hcv:secret/data/finance/prod/mysql#password` |

Use the name required by your provider. For a tool that expects one assignment, the same example looks like this.

```text
DB_PASSWORD=hcv:secret/data/finance/prod/mysql#password
```

You are done with configuration. There is no Bridge endpoint to call and no token file to create.

## 4. Verify a real read

Use a test database first. Start a fresh application request and check whether the connection succeeds. Keep passwords out of logs and screenshots. Saving the provider checks the reference format and workspace. Vault checks access when Gateway actually requests the credential.

If a read fails, verify the workspace, case of the field name and the `/data/` segment. Ask the platform team to check the [login and read permissions](gateway-install-verification.md). Send the error code and time of the request. Keep sensitive paths, tokens and values out of support tickets.

## Private-key JWT sources

Private-key JWT uses the same explicit workspace Broker identity as ordinary
HCV reads. Sources must be Vault-backed `hcv:` locators. Every signing input is
read fresh, bypassing request TTL. Absent/wrong workspace,
invalid selectors, unavailable bindings and Vault denials fail closed. There is
no static/files/system identity fallback or field registration step. Vault ACLs
are document/path granular, so sibling fields of an authorized document can be
selected. Keep signing material in a suitably isolated Vault document.

Refresh occurs inclusively at the refresh-before deadline even when PEM is
unchanged. When the lead covers the token lifetime, the next deadline uses half
the returned lifetime to avoid repeated sibling exchanges. A failed exchange
keeps the old memory token usable only until its original hard expiry. Exchange
and pending publication retries use bounded backoff, clamped to a still-valid
token's expiry. Publication tracks both token value and expiry, and stale RPC
completions cannot overwrite a replacement binding or a newer output.

Synthetic outputs remain owner-bound, expiring process memory. They are not
written to Vault or routed through VaultInject. Ordinary HCV resolves on request. Optional positive `broker.checkInterval`
uses native stable placeholders and observed-source metadata nudges with one
local Gateway/Bridge pair; it is not a committed-handle inventory. With zero or
omission there is no background notification; see [refresh compatibility](../README.md#refresh-and-official-openshell-compatibility).
The former mapping-driven injection and management API are removed. Tests use fake identities, in-memory
storage and fake Gateway/token endpoints; they do not validate a live Kubernetes,
Vault, Gateway or identity-provider deployment.

### Explicit Base64 private-key sources

PKJWT profiles may use `#base64(private_key)` or `#base64url(private_key)` in
`credentials.<name>.private_key_ref`. Encode the complete PEM once, including its
BEGIN/END lines and newlines. Standard Base64 requires padding; Base64url accepts
padded or unpadded input. Plain `#private_key` keeps the PEM unchanged, with no
automatic decoding. Base64 is an encoding, not encryption.

Only the private-key source annotation accepts these wrappers. The synthetic
`access_token_ref` must remain canonical and differ from the underlying source
field. Reads still use the exact workspace Broker role, bypass request caching,
and reject invalid decoded text with sanitized errors. A role grant covers the
whole Vault KV document, including sibling fields; encoding adds no authority.

### Periodic PKJWT token snapshots and replica limits

Each discovered managed credential emits one INFO `private_key_jwt token_scan`
before the periodic reconcile decides to wait for retry, skip work, reuse a token,
or exchange it. The initial reconcile also emits this event. `scanned_at` uses the
controller clock; `token_state` is `missing`, `valid`, or `expired` at that instant.
Known `expires_at` and `next_refresh_at` are included, and unavailable timestamps
are omitted. The event identifies workspace, provider, profile and native
credential. It contains no token, key value, digest, locator or URL.

`snapshot_scope=replica_local` means this Bridge process only. Credentials sharing
a synthetic output within the process use the same observed shared expiry and
refresh time. Token memory and singleflight/output locks are process-local; they
are lost on restart and are not shared by Bridge replicas. A new process can mint
a cold token only after it has discovered the profile and registered the exact
owner/reference binding, and only with working Gateway connectivity and authorized
source access. Broker workspace authentication remains required. Before a matching
memory binding exists, the ordinary HCV path can attempt to read the synthetic
output locator and return Vault 404.

Multiple Gateway/Bridge instances also require consistent live Provider/profile
metadata and bound references, and compatible Bridge handle storage and encryption
keys for any handles routed between instances. Sharing metadata or a PostgreSQL
handle store does not share PKJWT tokens or locks. Independent processes may mint
duplicate tokens and issue competing Provider CAS updates; existing CAS/replay
handling does not provide a cluster-wide refresh coordinator. IdP-specific
multiple-token/invalidation behavior still matters. Other credentials and IdPs
continue through their existing paths. This local diagnostic change implements
no HA coordination and does not establish production multi-replica end-to-end
support; the single-active-Gateway recommendation in [design.md](design.md)
remains. A token snapshot or accepted publication receipt also does not establish
Supervisor application. Planned SIGTERM uses only a bounded recent-delivery
opportunity while keeping UDS available, not an installation-confirmation barrier;
see the [shutdown boundary](../README.md#refresh-and-official-openshell-compatibility).
For installation evidence, use the existing `GetSandboxProviderStatus` receipts for
that observation.

### Resolve failure boundaries

Ordinary credential RPC logs, including `GetCapabilities`, contain method/status/duration but no cumulative `cache_hit` or `cache_miss` attributes. Internal cache statistics retain their existing hit/miss semantics; sanitized failure diagnostics remain.

Driver failure logs identify the caller boundary as `resolve_origin=gateway_rpc`;
they do not identify a sandbox because ResolveCredentials has no sandbox identity.
`memory_binding=matched` with `fallback=false` means an owner/reference matched
this process's PKJWT binding. `memory_state_at_lookup` is observed under the
registry's original lock, before a failing refresh or wait; it is not an extra
lookup or a later global-state assertion. A source Vault HTTP 404 can therefore
appear as `upstream_vault_http_status=404` while the outgoing `grpc_code` is
`Unavailable`. The driver does not retry that request through ordinary HCV.

An unmatched or disabled registry enters the ordinary resolver. Its batch warning
includes sanitized request IDs, `candidate_*` locator metadata, `batch_size` and
`failure_scope=batch`; candidates are not all claimed to have failed. Only a typed
Vault dependency status permits `vault_http_status`. An enabled lookup that is
unmatched uses `fallback=true` and `hcv_fallback` (or `vault_fallback` with typed
Vault status). With the registry disabled, the read is direct: `fallback=false`
and `hcv_direct` (or `vault_direct` with typed Vault status).
Missing fields and untyped backend failures do not invent HTTP statuses.
`memory_binding=disabled` is distinct from `unmatched`, and an arbitrary ordinary
reference is not labeled PKJWT. A stored handle lookup failure is separately marked
`input_phase=stored_handle_lookup` with `memory_binding=not_checked` and no fallback.

Source read warnings distinguish a missing document, missing field, invalid data,
and authorization failure using fixed categories and an actual typed HTTP status
when available. PKJWT key decoding/PEM parsing and token exchange use separate
stages. Warning metadata may include canonical mount, logical path and normalized
field (bounded and validated); protect diagnostic log access accordingly. Raw
locators, values, SDK response bodies, PEM and token contents are never logged.
Ordinary batch fields are candidates, not proof that each field failed. Gateway
publication diagnostics retain only bounded, owner-scoped target identity and
revision metadata and explicitly report Supervisor application as unobserved.

### Single identity configuration source

Both Helm values and hand-written Bridge configuration use only
`tenant.workspaces`, a list of `{workspace, sa, role}` entries. `broker` controls
enablement, audience, request TTL and a reserved zero-only background check interval; it
contains no user mapping.
Loading/validation derives an internal workspace binding map from the list. This
map is not a second serialized configuration source. Duplicate workspaces and
invalid namespace/service-account/role entries fail closed. `broker.bindings`
is rejected, including when mixed with the list. `tenant.mappings`, `tenant.admin`,
registration tokens, policyOnly flags, prefixes, static/files HCV and VaultInject
remain unsupported. This change does not add field-level authorization: the
selected Vault role still authorizes whole KV documents.
