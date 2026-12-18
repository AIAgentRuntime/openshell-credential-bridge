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

Use `hcv:secret/kv/data/mydata#api_key` to read the original string. If the
Vault field contains Base64 text, use this flag when creating the provider.

```sh
--credential 'LLMKEY=hcv:secret/kv/data/mydata#base64(api_key)'
```

OCB checks access to `api_key` and transforms its value when Gateway requests
the credential. In registration mode, register the plain key `api_key`.

| Selector | What Gateway receives |
| --- | --- |
| `#base64(api_key)` | Text decoded from standard Base64 with required padding |
| `#base64url(api_key)` | Text decoded from URL-safe Base64 with or without padding |
| `#hex(api_key)` | Text decoded from hexadecimal |
| `#json(config)` | Compact JSON from a string containing JSON text. JSON strings keep their quotes. |

Use one function per field. OCB rejects unknown or nested functions when
saving the credential. Invalid input fails resolution for the whole batch.
Decoded text must be nonempty UTF-8 without NUL bytes.

If the Vault field already starts with `-----BEGIN CERTIFICATE-----`, use
the plain field. Use `#base64(cert)` only if the **entire PEM file**, including
the header and footer, was Base64-encoded. OCB preserves the decoded line
breaks and returns text to Gateway. It does not create a sandbox file.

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
