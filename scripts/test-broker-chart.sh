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
storage: {allowManaged: true, encryption: {existingSecret: kek}}
EOF
cat >"$tmp/on.yaml" <<'EOF'
broker:
  enabled: true
  audience: vault
tenant:
  workspaces:
    - {workspace: team-a, sa: vault-sa, role: team-a-reader}
    - {workspace: team-b, sa: vault-sa, role: team-b-reader}
vault:
  address: https://vault.test:8200
  tls:
    caPEM: |
      -----BEGIN CERTIFICATE-----
      ZmFrZS1jZXJ0
      -----END CERTIFICATE-----
storage: {encryption: {existingSecret: kek}}
EOF
for mode in off on; do
  helm template ocb "$CHART" -f "$tmp/$mode.yaml" >"$tmp/$mode-all.yaml"
  helm template ocb "$CHART" -f "$tmp/$mode.yaml" --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml >"$tmp/$mode-patch.yaml"
done
CFG='select(.metadata.name=="ocb-openshell-credential-bridge-config") | .data["credential-bridge.yaml"] | fromyaml'
yqeq "explicit Broker enabled" "$tmp/on-all.yaml" "$CFG | .broker.enabled" true
yqeq "workspace SA" "$tmp/on-all.yaml" "$CFG | .tenant.workspaces[] | select(.workspace==\"team-a\") | .sa" vault-sa
yqeq "workspace role" "$tmp/on-all.yaml" "$CFG | .tenant.workspaces[] | select(.workspace==\"team-b\") | .role" team-b-reader
yqeq "strict request TTL default" "$tmp/on-all.yaml" "$CFG | .broker.requestTTL" 0s
yqeq "no stale fallback configuration" "$tmp/on-all.yaml" "$CFG | .broker.staleIfError" null
for key in allowedPrefixes writeAllowedPrefixes; do yqeq "no $key" "$tmp/on-all.yaml" "$CFG | .vault.$key" null; done
for key in role roles jwtPath; do yqeq "no static auth $key" "$tmp/on-all.yaml" "$CFG | .vault.auth.$key" null; done
for key in reader vaultInject cache; do yqeq "no retired $key" "$tmp/on-all.yaml" "$CFG | .$key" null; done
yqeq "no policy mode flag" "$tmp/on-all.yaml" "$CFG | .broker.policyOnly" null
yqeq "no mapping token directory" "$tmp/on-all.yaml" "$CFG | .broker.tokenDirectory" null
yqeq "managed only: no Vault config" "$tmp/off-all.yaml" "$CFG | .vault" null
yqeq "managed only: no Broker" "$tmp/off-all.yaml" "$CFG | .broker" null
yqeq "managed only: explicit storage opt in" "$tmp/off-all.yaml" "$CFG | .storage.allowManaged" true
for mode in on off; do
 hasnt "$mode: no Vault login token volume" credential-bridge-vault-token "$tmp/$mode-patch.yaml"
 hasnt "$mode: no mapping token volume" credential-bridge-broker-tokens "$tmp/$mode-patch.yaml"
 hasnt "$mode: no mapping admin token" credential-bridge-admin-token "$tmp/$mode-patch.yaml"
done
yqeq "managed only: no sidecar API identity" "$tmp/off-patch.yaml" 'select(.kind=="Deployment") | [.spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-gateway-api")] | length' $'0\n0'
yqeq "Broker: read-only API identity" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-gateway-api") | .readOnly' true
has "automount off" 'automountServiceAccountToken: false' "$tmp/on-patch.yaml"
has "fsGroup" 'fsGroup: 65532' "$tmp/on-patch.yaml"
yqeq "sidecar nonroot" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .securityContext.runAsNonRoot' true
yqeq "sidecar read-only filesystem" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .securityContext.readOnlyRootFilesystem' true
yqeq "sidecar drops capabilities" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .securityContext.capabilities.drop[0]' ALL
yqeq "memory socket" "$tmp/on-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-socket") | .emptyDir.medium' Memory
has "CA retained" 'ZmFrZS1jZXJ0' "$tmp/on-all.yaml"
yqeq "CA config path" "$tmp/on-all.yaml" "$CFG | .vault.tls.caFile" /etc/vault/ca.crt
V='storage: {encryption: {existingSecret: k}}'
reject "removed user bindings" 'not allowed' "$V
broker: {enabled: true, bindings: {team-a: {sa: vault-sa, role: r}}}
tenant: {workspaces: [{workspace: team-a, sa: vault-sa, role: r}]}"
reject "duplicate workspace different roles" 'duplicate tenant workspace' "$V
vault: {address: https://vault.test}
broker: {enabled: true}
tenant: {workspaces: [{workspace: team-a, sa: vault-sa, role: r}, {workspace: team-a, sa: vault-sa, role: other}]}"
reject "invalid workspace" 'pattern' "$V
vault: {address: https://vault.test}
broker: {enabled: true}
tenant: {workspaces: [{workspace: Team_A, sa: vault-sa, role: r}]}"
reject "empty role" 'role' "$V
vault: {address: https://vault.test}
broker: {enabled: true}
tenant: {workspaces: [{workspace: team-a, sa: vault-sa, role: ''}]}"
reject "tenant without Broker" 'workspaces' "$V
tenant: {workspaces: [{workspace: team-a, sa: vault-sa, role: r}]}"
reject "removed tenant admin" 'not allowed' "$V
tenant: {admin: {existingSecret: token}}"
yqeq "no second binding source rendered" "$tmp/on-all.yaml" "$CFG | .broker.bindings" null
reject "removed dead write-prefix flag" 'not allowed' "$V
vault: {writeAllowedPrefixes: []}"
reject "removed prefixes" 'not allowed' "$V
vault: {allowedPrefixes: []}"
reject "removed static role" 'not allowed' "$V
vault: {auth: {role: ambient}}"
reject "removed static role map" 'not allowed' "$V
vault: {auth: {roles: {a: ambient}}}"
reject "removed reader" 'not allowed' "$V
reader: {backend: files}"
reject "removed tenant mappings" 'not allowed' "$V
tenant: {mappings: []}"
reject "removed VaultInject" 'not allowed' "$V
vaultInject: {enabled: true}"
reject "removed policy mode" 'not allowed' "$V
broker: {policyOnly: true}"
reject "removed registration tokens" 'not allowed' "$V
broker: {existingSecret: tokens}"
reject "removed global cache" 'not allowed' "$V
cache: {ttl: 1s}"
reject "missing workspaces" 'workspaces' "$V
vault: {address: https://vault.test}
broker: {enabled: true}"
reject "missing binding SA" 'sa' "$V
vault: {address: https://vault.test}
broker: {enabled: true}
tenant: {workspaces: [{workspace: a, role: r}]}"
reject "missing binding role" 'role' "$V
vault: {address: https://vault.test}
broker: {enabled: true}
tenant: {workspaces: [{workspace: a, sa: s}]}"
reject "unsafe service account" 'pattern' "$V
vault: {address: https://vault.test}
broker: {enabled: true}
tenant: {workspaces: [{workspace: team-a, sa: '../bad', role: reader}]}"
reject "non-loopback vault http" 'address' "$V
vault: {address: http://vault.test:8200}
broker: {enabled: true}
tenant: {workspaces: [{workspace: team-a, sa: vault-sa, role: reader}]}"
reject "active without Broker" 'broker' "$V
broker: {checkInterval: 10s}
gatewayClient: {existingSecret: tls}
gateway: {fsGroup: 65532}"
reject "PKJWT without Broker" 'broker' "$V
privateKeyJWT: {enabled: true}
gatewayClient: {existingSecret: tls}
gateway: {fsGroup: 65532}"
helm template ocb "$CHART" -f "$tmp/on.yaml" --set broker.checkInterval=0s --set broker.requestTTL=1m --set privateKeyJWT.enabled=true --set privateKeyJWT.gatewayCredentialDriver=credential-bridge --set privateKeyJWT.gatewayCredentialRuntime=true --set gatewayClient.existingSecret=operator-tls --set gateway.fsGroup=65532 >"$tmp/active.yaml"
yqeq "official background checks stay disabled with PKJWT" "$tmp/active.yaml" "$CFG | .broker.checkInterval" 0s
yqeq "no separate active configuration" "$tmp/active.yaml" "$CFG | .activeHCV" null
yqeq "PKJWT coexistence" "$tmp/active.yaml" "$CFG | .privateKeyJWT.enabled" true
yqeq "exact chart omits prefixes with request caching and PKJWT" "$tmp/active.yaml" "$CFG | .vault.allowedPrefixes" null
yqeq "exact chart omits mappings" "$tmp/active.yaml" "$CFG | .broker.mappings" null
# Preserve storage/bootstrap and Gateway client regressions independently of HCV authorization.
for example in bridge postgres; do
  helm template ocb "$CHART" -f "$CHART/examples/$example-values.yaml" --set render.gatewayPatch=true >"$tmp/$example-patch.yaml"
  yqeq "$example: both workload patches retain fsGroup" "$tmp/$example-patch.yaml" 'select(.kind=="Deployment" or .kind=="StatefulSet") | .spec.template.spec.securityContext.fsGroup' $'65532\n65532'
done
helm template ocb "$CHART" -f "$tmp/off.yaml" --set storage.initialize=true >"$tmp/bootstrap.yaml"
yqeq "bootstrap Job rendered" "$tmp/bootstrap.yaml" 'select(.kind=="Job") | .spec.template.spec.containers[0].args[-1]' --init-storage
yqeq "bootstrap uses sidecar fsGroup" "$tmp/bootstrap.yaml" 'select(.kind=="Job") | .spec.template.spec.securityContext.fsGroup' 65532
helm template ocb "$CHART" -f "$tmp/off.yaml" --set storage.persistence.storageClass=fast-ssd >"$tmp/pvc.yaml"
yqeq "SQLite PVC storageClass" "$tmp/pvc.yaml" 'select(.kind=="PersistentVolumeClaim") | .spec.storageClassName' fast-ssd
helm template ocb "$CHART" -f "$tmp/off.yaml" --set storage.existingClaim=bridge-data --set render.gatewayPatch=true >"$tmp/existing-patch.yaml"
yqeq "SQLite existing claim mounted" "$tmp/existing-patch.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.persistentVolumeClaim) | .persistentVolumeClaim.claimName' bridge-data
helm template ocb "$CHART" -f "$tmp/off.yaml" --set storage.existingClaim=bridge-data >"$tmp/existing.yaml"
hasnt "existing claim creates no PVC" '^kind: PersistentVolumeClaim$' "$tmp/existing.yaml"
helm template ocb "$CHART" -f "$CHART/examples/postgres-values.yaml" --set storage.initialize=true >"$tmp/postgres-bootstrap.yaml"
hasnt "Postgres bootstrap creates no PVC" '^kind: PersistentVolumeClaim$' "$tmp/postgres-bootstrap.yaml"
yqeq "Postgres bootstrap Job rendered" "$tmp/postgres-bootstrap.yaml" 'select(.kind=="Job") | .spec.template.spec.containers[0].args[-1]' --init-storage
hasnt "Postgres Gateway mounts no SQLite data" 'mountPath: /data' "$tmp/postgres-patch.yaml"

PJ="$CHART/examples/privatejwt-values.yaml"
helm template ocb "$CHART" -f "$PJ" >"$tmp/pkjwt.yaml"
yqeq "PKJWT internal provider scheduling" "$tmp/pkjwt.yaml" "$CFG | .privateKeyJWT.providerPollInterval" null
for bad in providerPollInterval=15s providerPollIntervall=15s; do
  if err="$(helm template ocb "$CHART" -f "$PJ" --set "privateKeyJWT.$bad" 2>&1)"; then ng "PKJWT rejects $bad";
  elif [[ "$err" == *"${bad%%=*}"* ]]; then ok "PKJWT rejects $bad"; else ng "PKJWT rejection identifies $bad"; fi
done
reject "retired stale window" staleIfError "$V
broker: {staleIfError: 1s}"
reject "retired active config" activeHCV "$V
activeHCV: {enabled: true}"
reject "retired active cadence block" activeHCV "$V
activeHCV: {pollInterval: 10s}"
for ttl in -1s 25h 24h1ns 23.0000000000047225h3599999999984ns bad 60; do
  reject "rejects invalid TTL $ttl" 'broker.requestTTL' "$(<"$tmp/on.yaml")
broker: {enabled: true, requestTTL: '$ttl'}"
done
reject "TTL requires broker" 'broker.requestTTL' "$(<"$tmp/off.yaml")
broker: {requestTTL: 1s}"
for ttl in 0s 500ms 0.5s 23h60m 24h 24.0000000000002777h 23.999999999999999h1ns; do
  helm template ocb "$CHART" -f "$tmp/on.yaml" --set-string "broker.requestTTL=$ttl" >"$tmp/ttl.yaml"
  yqeq "valid TTL $ttl" "$tmp/ttl.yaml" "$CFG | .broker.requestTTL" "$ttl"
done
for cadence in -1s 0.5s 24h1s bad; do
  reject "rejects invalid background cadence $cadence" 'broker.checkInterval' "$(<"$tmp/on.yaml")
broker: {enabled: true, checkInterval: $cadence}
gatewayClient: {existingSecret: operator-tls}
gateway: {fsGroup: 65532}"
done
# Positive checks use the official metadata API and the existing operator TLS.
helm template ocb "$CHART" -f "$PJ" --set broker.checkInterval=10s >"$tmp/checks.yaml"
yqeq "positive checks coexist with PKJWT" "$tmp/checks.yaml" "$CFG | .broker.checkInterval" 10s
helm template ocb "$CHART" -f "$tmp/on.yaml" --set broker.checkInterval=10s --set gatewayClient.existingSecret=operator-tls --set gateway.fsGroup=65532 --set render.gatewayPatch=true >"$tmp/checks-only.yaml"
yqeq "checks alone render operator TLS" "$tmp/checks-only.yaml" "$CFG | .gateway.clientCertFile" /run/secrets/gateway/tls.crt
yqeq "checks alone do not enable PKJWT" "$tmp/checks-only.yaml" "$CFG | .privateKeyJWT" null
has "checks alone mount operator TLS" credential-bridge-gateway-client-tls "$tmp/checks-only.yaml"
if err="$(helm template ocb "$CHART" -f "$tmp/on.yaml" --set broker.checkInterval=10s 2>&1 >/dev/null)"; then ng "checks require mTLS";
elif [[ "$err" == *existingSecret* ]]; then ok "checks require mTLS"; else ng "checks missing TLS diagnostic"; fi
for zero in 0 0s 0h 0m0s; do
  helm template ocb "$CHART" -f "$tmp/on.yaml" --set-string "broker.checkInterval=$zero" >"$tmp/zero.yaml"
  yqeq "zero $zero needs no Gateway client" "$tmp/zero.yaml" "$CFG | .gateway" null
done
helm template ocb "$CHART" -f "$tmp/on.yaml" --set broker.checkInterval=0s --set broker.requestTTL=1m >"$tmp/active-off.yaml"
yqeq "request TTL alone works without Gateway client" "$tmp/active-off.yaml" "$CFG | .broker.requestTTL" 1m
yqeq "zero cadence needs no Gateway client" "$tmp/active-off.yaml" "$CFG | .gateway" null
yqeq "zero cadence renders no active controller" "$tmp/active-off.yaml" "$CFG | .activeHCV" null
reject "unknown top-level value" typoTopLevel "$V
typoTopLevel: 1"
yqeq "PKJWT client certificate path" "$tmp/pkjwt.yaml" "$CFG | .gateway.clientCertFile" /run/secrets/gateway/tls.crt
for source in bundled secret configmap; do
  args=()
  [[ "$source" != secret ]] || args+=(--set gatewayClient.serverCA.existingSecret=gateway-server-ca)
  [[ "$source" != configmap ]] || args+=(--set gatewayClient.serverCA.existingConfigMap=gateway-server-ca)
  helm template ocb "$CHART" -f "$PJ" --set render.gatewayPatch=true --show-only templates/gateway-patch.yaml "${args[@]}" >"$tmp/tls-$source.yaml"
  yqeq "$source TLS: Deployment and StatefulSet" "$tmp/tls-$source.yaml" '.kind' $'Deployment\nStatefulSet'
  yqeq "$source TLS: client Secret" "$tmp/tls-$source.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-gateway-client-tls") | .secret.secretName' openshell-credential-bridge-operator-tls
  yqeq "$source TLS: directory mount without subPath" "$tmp/tls-$source.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-gateway-client-tls") | .subPath' null
  yqeq "$source TLS: read-only client mount" "$tmp/tls-$source.yaml" 'select(.kind=="Deployment") | .spec.template.spec.initContainers[] | select(.name=="credential-bridge") | .volumeMounts[] | select(.name=="credential-bridge-gateway-client-tls") | .mountPath + "@" + (.readOnly | tostring)' /run/secrets/gateway@true
  expected=0; [[ "$source" != bundled ]] || expected=1
  yqeq "$source TLS: client CA key conditional" "$tmp/tls-$source.yaml" 'select(.kind=="Deployment") | .spec.template.spec.volumes[] | select(.name=="credential-bridge-gateway-client-tls") | .secret.items | map(select(.key=="ca.crt")) | length' "$expected"
  if [[ "$source" != bundled ]]; then
    field=secret.secretName; [[ "$source" != configmap ]] || field=configMap.name
    yqeq "$source TLS: separate server CA" "$tmp/tls-$source.yaml" "select(.kind==\"Deployment\") | .spec.template.spec.volumes[] | select(.name==\"credential-bridge-gateway-server-ca\") | .$field" gateway-server-ca
  fi
  has "$source TLS: local startup probe" "probe-socket" "$tmp/tls-$source.yaml"
done
hasnt "no client TLS mount without Gateway client features" credential-bridge-gateway-client-tls "$tmp/off-patch.yaml"
if err="$(helm template ocb "$CHART" -f "$PJ" --set gatewayClient.existingSecret= 2>&1)"; then ng "PKJWT requires client Secret";
elif [[ "$err" == *existingSecret* ]]; then ok "PKJWT requires client Secret"; else ng "PKJWT missing Secret error: $err"; fi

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
sa="$(NS="$ns" yq '.tenant.workspaces[] | select(.workspace == strenv(NS)) | .sa' "$EV")"
[[ -n "$sa" && "$sa" != null ]] || { echo "No binding for $ns" >&2; exit 1; }
yqeq "rbac: issue only for the bound SA" "$RB" 'select(.kind=="Role") | .rules[0].resourceNames | join(",")' "$sa"
yqeq "rbac: matching RoleBinding namespace" "$RB" 'select(.kind=="RoleBinding") | .metadata.namespace' "$ns"
yqeq "rbac: RoleBinding refs Role" "$RB" 'select(.kind=="RoleBinding") | .roleRef.name' ocb-broker
yqeq "rbac: subject is Gateway SA" "$RB" 'select(.kind=="RoleBinding") | .subjects[0].name' openshell


echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
