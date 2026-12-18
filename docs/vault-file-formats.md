# Use a certificate or agent configuration file

First finish [the staging check](vault-files.md) using a synthetic value. For a real file, use a separate SecretProviderClass name, a dedicated Vault document and the role approved for the consuming Pod. Keep the test mount until you have verified the replacement.

## Choose the file contents

The [Vault CSI provider](https://github.com/hashicorp/vault-csi-provider/blob/v1.7.4/internal/provider/provider.go) writes one file per entry in `objects`. `objectName` becomes the filename. `secretKey` selects the Vault field. The following examples use mount `secret` and document `team-a/agent`. Ask the Vault owner to authorize `secret/data/team-a/agent`.

| Value in Vault | What to put in the object |
| --- | --- |
| PEM text starting with `-----BEGIN CERTIFICATE-----` | Omit `encoding` to preserve the text |
| Standard Base64 of the entire PEM file | Set `encoding: base64` to decode once before writing |
| A JSON, TOML or YAML file stored as a single text field | Omit `encoding`. Include all required line breaks in Vault. |
| Hex-encoded file | Set `encoding: hex` |

For example, assume `client_cert` contains Base64 of an entire PEM and `agent_config` contains JSON text. Copy the working class from step 4, keeping its role and TLS settings **only if** they apply to this document.

```bash
export FILE_SPC=team-a-agent-files
cat > "$WORK/objects.yaml" <<'EOF'
- objectName: client.pem
  secretPath: secret/data/team-a/agent
  secretKey: client_cert
  encoding: base64
- objectName: agent.json
  secretPath: secret/data/team-a/agent
  secretKey: agent_config
EOF
export OBJECTS_FILE="$WORK/objects.yaml"
yq '.metadata.name = strenv(FILE_SPC) |
    .spec.parameters.objects = load_str(strenv(OBJECTS_FILE))' \
  "$WORK/spc.yaml" > "$WORK/agent-files.yaml"
kubectl -n "$NS" create -f "$WORK/agent-files.yaml"
```

Every container mounting this directory can read both files subject to file permissions. Keep unrelated files in separate classes and documents. If you only need one file, remove the other entry before creating the class.

## A. Give the agent a path

For a second mount, use new names in steps 6 and 7 of [the sandbox guide](sandbox-files.md#6-bind-one-read-only-claim). Replace the assignments in those steps with this block. Keep the original names for cleanup.

```bash
export SPC="$FILE_SPC"
export PV="agent-files-$NS"
export CLAIM=agent-files
export BOX=agent-files
```

For inline injection, have the admission owner reference this class.
Use the whole directory and point the agent at the following paths.

- `/etc/vault-secrets/client.pem`
- `/etc/vault-secrets/agent.json`

With OpenSSL and jq installed in the sandbox, validate the formats without printing either file.

```bash
openshell --gateway "$GW" --workspace "$WS" sandbox exec -n "$BOX" -- sh -ec '
  openssl x509 -in /etc/vault-secrets/client.pem -noout -checkend 0
  jq -e "type == \"object\"" /etc/vault-secrets/agent.json >/dev/null
  echo PASS'
```

This checks certificate parsing and expiry plus JSON object syntax. Verify the agent's own schema and reload behavior separately.

## B. Return text to Gateway

In [the Gateway values](gateway-files.md#5-prepare-one-helm-values-file), change the CSI class to `team-a-agent-files` and use the following entries under `reader.files.mappings`. Keep the original volume, mount root and directory mount. Add the path to `vault.allowedPrefixes` as shown. Preserve other mappings still in use.

```yaml
reader:
  files:
    mappings:
      - mount: secret
        path: team-a/agent
        key: client_cert
        file: /var/run/credential-files/csi/client.pem
      - mount: secret
        path: team-a/agent
        key: agent_config
        file: /var/run/credential-files/csi/agent.json
vault:
  allowedPrefixes:
    - mount: secret
      prefix: team-a/agent
```

For a fresh install, continue at step 6. For an existing files installation, upgrade the Bridge with the edited values, then repeat the Gateway upgrade in step 7. Do not initialize storage again. If providers still use the old class, add a separate volume and mount root or migrate the consumers before replacing it.

```bash
helm upgrade bridge "$CHART" -n "$NS" -f "$VALUES" --wait
```

Use `hcv:secret/data/team-a/agent#client_cert` and `hcv:secret/data/team-a/agent#agent_config`. CSI already decoded the certificate. Applying `base64Decode` again would fail. Gateway receives text. This does not configure a TLS client or create a sandbox file.
