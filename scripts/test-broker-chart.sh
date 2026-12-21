#!/usr/bin/env bash
# Offline tests for the broker Chart values/rendering and the Gateway post-renderer.
# Only helm template, kubectl kustomize and yq v4. No cluster, no network, no credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
CHART="charts/openshell-credential-bridge"
PR="$CHART/post-renderer/inject-sidecar.sh"
for c in helm yq kubectl; do command -v "$c" >/dev/null || { echo "missing $c" >&2; exit 2; }; done
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
pass=0; fail=0
ok(){ pass=$((pass+1)); printf 'ok   %s\n' "$1"; }
ng(){ fail=$((fail+1)); printf 'FAIL %s\n' "$1"; }
has(){ if grep -q "$2" "$3"; then ok "$1"; else ng "$1"; fi; }
hasnt(){ if grep -q "$2" "$3"; then ng "$1"; else ok "$1"; fi; }
yqeq(){ local got; got="$(yq -N "$3" "$2")"
  if [[ "$got" == "$4" ]]; then ok "$1"; else ng "$1 (got '$got')"; fi; }
reject(){ # desc expected-error-substring full-values-yaml
  printf '%s\n' "$3" >"$tmp/bad.yaml"
  local err
  if err="$(helm template ocb "$CHART" -f "$tmp/bad.yaml" 2>&1 >/dev/null)"; then ng "$1 (bad values accepted)"
  elif [[ "$err" == *"$2"* ]]; then ok "$1"; else ng "$1: $(head -c 100 <<<"$err")"; fi; }
cat >"$tmp/off.yaml" <<'EOF'
vault:
  address: https://vault.test:8200
  auth: {role: gw-role}
  allowedPrefixes: [{mount: secret, prefix: "team-a/"}]
  tls:
    caPEM: |
      -----BEGIN CERTIFICATE-----
      ZmFrZS1jZXJ0
      -----END CERTIFICATE-----
tenant: {admin: {existingSecret: admin-token}}
storage: {encryption: {existingSecret: kek}}
EOF
cat >"$tmp/on.yaml" <<'EOF'
broker:
  enabled: true
  bindings:
    team-a: {sa: vault-sa, role: team-a-reader}
    team-b: {sa: vault-sa, role: team-b-reader}
  existingSecret: ws-tokens
vault:
  address: https://vault.test:8200
  tls:
    caPEM: |
      -----BEGIN CERTIFICATE-----
      ZmFrZS1jZXJ0
      -----END CERTIFICATE-----
tenant: {admin: {existingSecret: admin-token}}
storage: {encryption: {existingSecret: kek}}
EOF
helm template ocb "$CHART" -f "$tmp/off.yaml" >"$tmp/off-all.yaml"
helm template ocb "$CHART" -f "$tmp/on.yaml" >"$tmp/on-all.yaml"
helm template ocb "$CHART" -f "$tmp/off.yaml" --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml >"$tmp/off-patch.yaml"
helm template ocb "$CHART" -f "$tmp/on.yaml" --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml >"$tmp/on-patch.yaml"
CFG='select(.metadata.name=="ocb-openshell-credential-bridge-config") | .data["credential-bridge.yaml"] | fromyaml'
# configmap: broker bindings rendering, on vs off
yqeq "broker: no path prefixes" "$tmp/on-all.yaml" "$CFG | .vault.allowedPrefixes" null
yqeq "config: broker enabled" "$tmp/on-all.yaml" "$CFG | .broker.enabled" true
yqeq "config: binding team-a sa" "$tmp/on-all.yaml" "$CFG | .broker.bindings.\"team-a\".sa" vault-sa
yqeq "config: binding team-b role" "$tmp/on-all.yaml" "$CFG | .broker.bindings.\"team-b\".role" team-b-reader
yqeq "config: workspace token directory" "$tmp/on-all.yaml" "$CFG | .broker.tokenDirectory" /etc/ocb-workspaces
yqeq "config: broker placeholder Vault role" "$tmp/on-all.yaml" "$CFG | .vault.auth.role" broker-disabled-default
yqeq "config: admin token file" "$tmp/on-all.yaml" "$CFG | .server.adminTokenFile" /etc/credentials-admin/token
yqeq "config: off has no broker section" "$tmp/off-all.yaml" "$CFG | .broker" null
yqeq "config: off keeps Vault role" "$tmp/off-all.yaml" "$CFG | .vault.auth.role" gw-role
# patch: projected API tokens, broker off (Vault login JWT) vs on (Gateway API identity)
yqeq "off: projected JWT audience" "$tmp/off-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-vault-token") | .projected.sources[0].serviceAccountToken.audience' vault
yqeq "off: projected JWT expiry" "$tmp/off-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-vault-token") | .projected.sources[0].serviceAccountToken.expirationSeconds' 3600
yqeq "off: sidecar mounts JWT read-only" "$tmp/off-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-vault-token") | .readOnly' true
if yq ea -e '[.spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-gateway-api")] | length == 0' "$tmp/off-patch.yaml" >/dev/null; then
  ok "off: sidecars do not receive API identity"
else ng "off: sidecars received API identity"; fi
hasnt "on: no projected Vault JWT" credential-bridge-vault-token "$tmp/on-patch.yaml"
yqeq "on: API identity token" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-gateway-api") | .projected.sources[0].serviceAccountToken.path' token
yqeq "on: API identity CA source" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-gateway-api") | .projected.sources[1].configMap.name' kube-root-ca.crt
yqeq "on: API identity namespace" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-gateway-api") | .projected.sources[2].downwardAPI.items[0].path' namespace
yqeq "on: sidecar mounts API identity read-only" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-gateway-api") | .readOnly' true
hasnt "off: no broker-tokens volume" credential-bridge-broker-tokens "$tmp/off-patch.yaml"
# patch: workspace credential Secret, CA, SA hardening, secure mounts
yqeq "on: workspace tokens Secret" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-broker-tokens") | .secret.secretName' ws-tokens
yqeq "on: workspace tokens 0440" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-broker-tokens") | .secret.defaultMode' 0440
yqeq "patch: admin token 0400" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-admin-token") | .secret.defaultMode' 0400
has "patch: automountServiceAccountToken false" 'automountServiceAccountToken: false' "$tmp/on-patch.yaml"
has "patch: fsGroup 65532" 'fsGroup: 65532' "$tmp/on-patch.yaml"
yqeq "sidecar runAsNonRoot" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .securityContext.runAsNonRoot' true
yqeq "sidecar readOnlyRootFilesystem" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .securityContext.readOnlyRootFilesystem' true
yqeq "sidecar drops all capabilities" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .securityContext.capabilities.drop[0]' ALL
yqeq "socket volume is memory emptyDir" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-socket") | .emptyDir.medium' Memory
yqeq "CA ConfigMap rendered" "$tmp/on-all.yaml" 'select(.kind=="ConfigMap") | select(.metadata.name=="ocb-openshell-credential-bridge-vault-ca") | .metadata.name' ocb-openshell-credential-bridge-vault-ca
has "CA content rendered" 'ZmFrZS1jZXJ0' "$tmp/on-all.yaml"
yqeq "CA mounted read-only at /etc/vault" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-vault-ca") | .readOnly' true
yqeq "config: tls.caFile set" "$tmp/on-all.yaml" "$CFG | .vault.tls.caFile" /etc/vault/ca.crt
# bad values must be rejected (JSON schema or template fail)
V='vault: {address: "https://v.test:8200", auth: {role: g}, allowedPrefixes: [{mount: secret, prefix: a/}]}
storage: {encryption: {existingSecret: k}}'
reject "broker without tenant.admin secret" schema "$V
broker: {enabled: true, bindings: {team-a: {sa: s, role: r}}}"
reject "broker with vault.auth.roles" "must be empty" 'broker: {enabled: true, bindings: {team-a: {sa: s, role: r}}}
vault: {address: "https://v.test:8200", auth: {role: g, roles: {team-a: r2}}, allowedPrefixes: [{mount: secret, prefix: a/}]}
tenant: {admin: {existingSecret: t}}
storage: {encryption: {existingSecret: k}}'
reject "binding without sa" schema "$V
broker: {enabled: true, bindings: {team-a: {role: r}}}
tenant: {admin: {existingSecret: t}}"
reject "non-DNS workspace key" schema "$V
broker: {enabled: true, bindings: {Team_A: {sa: s, role: r}}}
tenant: {admin: {existingSecret: t}}"
reject "empty bindings" schema "$V
broker: {enabled: true, bindings: {}}
tenant: {admin: {existingSecret: t}}"
helm template ocb "$CHART" -f "$CHART/examples/workspace-policy-values.yaml" \
  --set privateKeyJWT.enabled=true --set gatewayClient.existingSecret=gc --set gateway.fsGroup=65532 \
  --set vault.allowedPrefixes[0].mount=secret --set vault.allowedPrefixes[0].prefix=private-keys/ >"$tmp/policy-pkjwt.yaml"
yqeq "policy with PKJWT" "$tmp/policy-pkjwt.yaml" "$CFG | .privateKeyJWT.enabled" true
yqeq "PKJWT source mount" "$tmp/policy-pkjwt.yaml" "$CFG | .vault.allowedPrefixes[0].mount" secret
yqeq "PKJWT source prefix" "$tmp/policy-pkjwt.yaml" "$CFG | .vault.allowedPrefixes[0].prefix" private-keys/
reject "mapping broker with PKJWT" schema "$V
broker: {enabled: true, bindings: {team-a: {sa: s, role: r}}}
privateKeyJWT: {enabled: true}
gatewayClient: {existingSecret: gc}
gateway: {fsGroup: 65532}
tenant: {admin: {existingSecret: t}}"
reject "privateKeyJWT without gatewayClient secret" schema "$V
privateKeyJWT: {enabled: true}"
# Deployment-managed identities need no registration endpoint.
helm template ocb "$CHART" -f "$CHART/examples/workspace-policy-values.yaml" >"$tmp/policy.yaml"
yqeq "policy: direct reads" "$tmp/policy.yaml" "$CFG | .broker.policyOnly" true
yqeq "policy: role" "$tmp/policy.yaml" "$CFG | .broker.bindings.\"t-00000-os-1-rt\".role" runtime-one-reader
yqeq "policy: no prefixes" "$tmp/policy.yaml" "$CFG | .vault.allowedPrefixes" null
yqeq "policy: no admin" "$tmp/policy.yaml" "$CFG | .server.adminAddress" null
reject "policy: duplicate workspace" "duplicate tenant workspace" "$V
broker: {enabled: true}
tenant: {workspaces: [{workspace: a, sa: s, role: r}, {workspace: a, sa: s, role: r2}]}"
reject "policy: no broker" "requires broker.enabled" "$V
tenant: {workspaces: [{workspace: a, sa: s, role: r}]}"
reject "policy: missing role" schema "$V
broker: {enabled: true}
tenant: {workspaces: [{workspace: a, sa: s}]}"
reject "policy: cannot combine identity sources" schema "$V
broker: {enabled: true, bindings: {a: {sa: s, role: r}}}
tenant: {workspaces: [{workspace: a, sa: s, role: r}]}"
# post-renderer against minimal Gateway Deployment / StatefulSet samples
gwmanifest(){
  local extra=""
  if [[ $1 == StatefulSet ]]; then extra="  serviceName: openshell"; fi
  cat >"$tmp/gw.yaml" <<EOF
apiVersion: apps/v1
kind: $1
metadata: {name: openshell, namespace: gw}
spec:
  replicas: 1
  selector: {matchLabels: {app: openshell}}
$extra
  template:
    metadata: {labels: {app: openshell}}
    spec:
      serviceAccountName: openshell
      containers: [{name: openshell-gateway, image: gw:1}]
EOF
}
prtest(){
  gwmanifest "$1"
  local out="$tmp/patched-$1.yaml"
  if ! "$PR" ocb "$CHART" -f "$tmp/on.yaml" <"$tmp/gw.yaml" >"$out" 2>"$tmp/pr.err"; then
    ng "post-renderer $1: $(head -c 120 "$tmp/pr.err")"; return
  fi
  yqeq "$1: exactly one bridge sidecar" "$out" '[.spec.template.spec.initContainers[] | select(.name=="credential-bridge")] | length' 1
  yqeq "$1: native sidecar restartPolicy" "$out" '.spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .restartPolicy' Always
  yqeq "$1: gateway mounts socket" "$out" '.spec.template.spec.containers[0] | select(.name=="openshell-gateway") | .volumeMounts[0] | .name + "@" + .mountPath' credential-bridge-socket@/run/openshell
  yqeq "$1: fsGroup patched" "$out" '.spec.template.spec.securityContext.fsGroup' 65532
  yqeq "$1: preserves Gateway SA" "$out" '.spec.template.spec.serviceAccountName' openshell
  yqeq "$1: workspace tokens only on sidecar" "$out" '[.spec.template.spec.containers[].volumeMounts[]? | select(.name=="credential-bridge-broker-tokens")] | length' 0
  yqeq "$1: sidecar reads workspace tokens" "$out" '.spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-broker-tokens" and .mountPath=="/etc/ocb-workspaces") | .readOnly' true
  yqeq "$1: Gateway never receives admin or KEK" "$out" '[.spec.template.spec.containers[].volumeMounts[]? | select(.name=="credential-bridge-admin-token" or .name=="credential-bridge-kek")] | length' 0
  has "$1: checksum annotation" 'checksum/credential-bridge-config' "$out"
}
prtest Deployment
prtest StatefulSet
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n' >"$tmp/none.yaml"
if "$PR" ocb "$CHART" -f "$tmp/on.yaml" <"$tmp/none.yaml" >/dev/null 2>&1; then
  ng "post-renderer rejects missing Gateway workload"
else ok "post-renderer rejects missing Gateway workload"; fi
# RBAC example: resourceNames must pin exactly the SAs named in the example bindings
RB="$CHART/examples/broker-rbac.yaml"; EV="$CHART/examples/broker-values.yaml"
yqeq "rbac: one narrow role rule" "$RB" 'select(.kind=="Role") | .rules | length' 1
yqeq "rbac: resource serviceaccounts/token" "$RB" 'select(.kind=="Role") | .rules[0].resources | join(",")' serviceaccounts/token
yqeq "rbac: verb create only" "$RB" 'select(.kind=="Role") | .rules[0].verbs | join(",")' create
ns="$(yq 'select(.kind=="Role") | .metadata.namespace' "$RB")"
sa="$(NS="$ns" yq '.broker.bindings[strenv(NS)].sa' "$EV")"
[[ -n "$sa" && "$sa" != null ]] || { echo "No binding for $ns" >&2; exit 1; }
yqeq "rbac: issue only for the bound SA" "$RB" 'select(.kind=="Role") | .rules[0].resourceNames | join(",")' "$sa"
yqeq "rbac: matching RoleBinding namespace" "$RB" 'select(.kind=="RoleBinding") | .metadata.namespace' "$ns"
yqeq "rbac: RoleBinding refs Role" "$RB" 'select(.kind=="RoleBinding") | .roleRef.name' ocb-broker
yqeq "rbac: subject is Gateway SA" "$RB" 'select(.kind=="RoleBinding") | .subjects[0].name' openshell

# Policy-only Broker active discovery derives path authority from Vault roles.
helm template ocb "$CHART" -f "$CHART/examples/workspace-policy-values.yaml" \
  --set activeHCV.enabled=true --set activeHCV.pollInterval=5s \
  --set gatewayClient.existingSecret=operator-tls --set gateway.fsGroup=65532 --set-json 'vault.allowedPrefixes=[]' \
  --show-only templates/configmap.yaml >"$tmp/active-policy.yaml"
yq '.data."credential-bridge.yaml"' "$tmp/active-policy.yaml" >"$tmp/active-config.yaml"
yqeq 'active policy-only Broker accepts empty legacy prefixes' "$tmp/active-config.yaml" '.activeHCV.enabled' 'true'
yqeq 'active Broker rendered authority remains policyOnly' "$tmp/active-config.yaml" '.broker.policyOnly' 'true'
yqeq 'active Broker preserves explicitly empty prefixes' "$tmp/active-config.yaml" '.vault.allowedPrefixes | length' '0'

echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
