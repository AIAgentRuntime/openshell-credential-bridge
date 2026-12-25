{{- define "bridge.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "bridge.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "bridge.labels" -}}
app.kubernetes.io/name: {{ include "bridge.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "bridge.image" -}}
{{- printf "%s:%s" .Values.driver.image.repository (default .Chart.AppVersion .Values.driver.image.tag) -}}
{{- end -}}

{{- define "bridge.configMapName" -}}
{{- printf "%s-config" (include "bridge.fullname" .) -}}
{{- end -}}

{{/* The CA ConfigMap the sidecar mounts, whatever its source. Empty means no custom CA. */}}
{{- define "bridge.caConfigMapName" -}}
{{- if .Values.vault.tls.caPEM -}}
{{- printf "%s-vault-ca" (include "bridge.fullname" .) -}}
{{- else -}}
{{- .Values.vault.tls.existingConfigMap | default "" -}}
{{- end -}}
{{- end -}}

{{/*
Rolling-restart key for the Gateway Pod: any config or CA change lands here.
The CA's contents cannot be hashed (it may live in a ConfigMap this chart
never renders), so its name carries the change.
*/}}
{{- define "bridge.storageChecksum" -}}
{{- printf "%s%s" (include "bridge.config" .) (include "bridge.caConfigMapName" .) | sha256sum -}}
{{- end -}}

{{- define "bridge.caKey" -}}
{{- if .Values.vault.tls.caPEM -}}ca.crt{{- else -}}{{- .Values.vault.tls.key -}}{{- end -}}
{{- end -}}

{{- define "bridge.storageBackend" -}}
{{- $storage := .Values.storage | default dict -}}
{{- $storage.backend | default "sqlite" -}}
{{- end -}}

{{- define "bridge.config" -}}
{{- $storageBackend := include "bridge.storageBackend" . -}}
{{- $broker := .Values.broker -}}
{{- $ttl := $broker.requestTTL -}}
{{- $partPattern := "([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h)" -}}
{{- if not (regexMatch (printf "^[+]?(0|(%s)+)$" $partPattern) $ttl) }}{{ fail "broker.requestTTL must be a duration between 0 and 24h" }}{{ end }}
{{- $nanos := 0.0 -}}
{{- $scales := dict "ns" 1 "us" 1000 "µs" 1000 "μs" 1000 "ms" 1000000 "s" 1000000000 "m" 60000000000 "h" 3600000000000 -}}
{{- range $part := regexFindAll $partPattern $ttl -1 -}}
{{- $unit := regexFind "[^0-9.]+$" $part -}}
{{- $nanos = addf $nanos (floor (mulf ($part | trimSuffix $unit | float64) (get $scales $unit))) -}}
{{- end -}}
{{- if gt $nanos 86400000000000.0 }}{{ fail "broker.requestTTL must be between 0 and 24h" }}{{ end }}
{{- if and (not $broker.enabled) (gt $nanos 0.0) }}{{ fail "broker.requestTTL requires broker.enabled" }}{{ end }}
{{- $checks := not (regexMatch "^(0|(0+([.]0+)?(h|m|s))+)$" $broker.checkInterval) -}}
{{- $cadence := .Values.broker.checkInterval -}}
{{- if and $checks (not (regexMatch "^([0-9]+([.][0-9]+)?(h|m|s))+$" $cadence)) }}{{ fail "broker.checkInterval must be 0s or a positive duration between 1s and 24h" }}{{ end }}
{{- $seconds := 0.0 -}}
{{- range $part := regexFindAll "[0-9]+([.][0-9]+)?[hms]" $cadence -1 -}}
{{- $unit := regexFind "[hms]$" $part -}}
{{- $scale := 1 -}}
{{- if eq $unit "h" }}{{ $scale = 3600 }}{{ else if eq $unit "m" }}{{ $scale = 60 }}{{ end -}}
{{- $seconds = addf $seconds (mulf ($part | trimSuffix $unit | float64) $scale) -}}
{{- end -}}
{{- if or (gt $seconds 86400.0) (and $checks (lt $seconds 1.0)) }}{{ fail "broker.checkInterval must be 0s or between 1s and 24h" }}{{ end }}
{{- if and $checks (not $broker.enabled) }}{{ fail "broker.checkInterval requires broker.enabled" }}{{ end }}
{{- if hasKey .Values "activeHCV" }}{{ fail "activeHCV is removed; use broker.checkInterval" }}{{ end }}
{{- if hasKey $broker "staleIfError" }}{{ fail "broker.staleIfError is removed; expired reads fail closed" }}{{ end }}
{{- if hasKey .Values.privateKeyJWT "providerPollInterval" }}{{ fail "privateKeyJWT.providerPollInterval is removed; scheduling is internal" }}{{ end }}
{{- if and .Values.privateKeyJWT.enabled (not $broker.enabled) }}
{{- fail "privateKeyJWT requires broker.enabled" }}
{{- end }}
{{- if hasKey $broker "bindings" }}{{ fail "broker.bindings is removed; use tenant.workspaces" }}{{ end }}
{{- $workspaces := .Values.tenant.workspaces }}
{{- if and (not $broker.enabled) $workspaces }}{{ fail "tenant.workspaces requires broker.enabled" }}{{ end }}
{{- if $broker.enabled }}
{{- if or (not $workspaces) (gt (len $workspaces) 256) }}
{{- fail "broker.enabled requires 1-256 tenant.workspaces" }}
{{- end }}
{{- $seen := dict }}
{{- range $binding := $workspaces }}
{{- $workspace := $binding.workspace }}
{{- if hasKey $seen $workspace }}{{ fail "duplicate tenant workspace" }}{{ end }}
{{- $_ := set $seen $workspace true }}
{{- $sa := $binding.sa | default "" }}
{{- $role := $binding.role | default "" }}
{{- $saOK := and (le (len $sa) 253) (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?([.][a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$" $sa) }}
{{- $roleOK := and (gt (len $role) 0) (le (len $role) 512) (eq $role ($role | trim)) (not (regexMatch "[\x00-\x1F\x7F]" $role)) }}
{{- if or (not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" $workspace)) (gt (len $workspace) 63) (not $saOK) (not $roleOK) }}
{{- fail "invalid broker workspace, service account or Vault role" }}
{{- end }}
{{- end }}
{{- $addr := required "vault.address is required for Broker" .Values.vault.address }}
{{- $https := and (hasPrefix "https://" $addr) (not (contains " " $addr)) (not (contains "@" $addr)) (not (contains "?" $addr)) (not (contains "#" $addr)) }}
{{- $loopback := or (regexMatch "^http://(localhost|127[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3})(:[0-9]+)?$" $addr) (eq $addr "http://[::1]") (hasPrefix "http://[::1]:" $addr) }}
{{- if not (or $https $loopback) }}
{{- fail "vault.address must be https, or http only on loopback" }}
{{- end }}
vault:
  address: {{ $addr | quote }}
  namespace: {{ .Values.vault.namespace | quote }}
  auth:
    method: kubernetes
    mount: {{ .Values.vault.auth.mount | quote }}
  {{- if include "bridge.caConfigMapName" . }}
  tls:
    caFile: /etc/vault/ca.crt
  {{- end }}
  timeout: {{ .Values.vault.timeout | quote }}
  failFast: {{ .Values.vault.failFast }}
  retry:
    initialInterval: {{ .Values.vault.retry.initialInterval | quote }}
    maxInterval: {{ .Values.vault.retry.maxInterval | quote }}
    multiplier: {{ .Values.vault.retry.multiplier }}
    jitter: {{ .Values.vault.retry.jitter }}
broker:
  enabled: true
  audience: {{ $broker.audience | quote }}
  requestTTL: {{ $broker.requestTTL | quote }}
  checkInterval: {{ $broker.checkInterval | quote }}
tenant:
  workspaces:
    {{- toYaml $workspaces | nindent 4 }}
{{- end }}
server:
  logLevel: {{ .Values.driver.logLevel | quote }}
  socketPath: /run/openshell/credential-bridge.sock
  metricsAddress: {{ .Values.driver.metricsAddress | quote }}
{{- if or .Values.privateKeyJWT.enabled $checks }}
{{- if not .Values.gatewayClient.existingSecret }}
{{- fail "gatewayClient.existingSecret is required for privateKeyJWT or broker.checkInterval" }}
{{- end }}
{{- if not .Values.gateway.fsGroup }}
{{- fail "gateway.fsGroup is required with gatewayClient.existingSecret" }}
{{- end }}
{{- if and .Values.gatewayClient.serverCA.existingSecret .Values.gatewayClient.serverCA.existingConfigMap }}
{{- fail "gatewayClient server CA sources are mutually exclusive" }}
{{- end }}
{{- $gatewayMount := trimSuffix "/" .Values.gatewayClient.mountPath }}
gateway:
  target: {{ .Values.gatewayClient.target | quote }}
  caFile: {{ if or .Values.gatewayClient.serverCA.existingSecret .Values.gatewayClient.serverCA.existingConfigMap }}"/run/secrets/gateway-server-ca/ca.crt"{{ else }}{{ printf "%s/ca.crt" $gatewayMount | quote }}{{ end }}
  clientCertFile: {{ printf "%s/tls.crt" $gatewayMount | quote }}
  clientKeyFile: {{ printf "%s/tls.key" $gatewayMount | quote }}
  serverName: {{ .Values.gatewayClient.serverName | quote }}
  timeout: {{ .Values.gatewayClient.timeout | quote }}
{{- if .Values.privateKeyJWT.enabled }}
privateKeyJWT:
  enabled: true
  gatewayCredentialDriver: {{ .Values.privateKeyJWT.gatewayCredentialDriver | quote }}
  gatewayCredentialRuntime: {{ .Values.privateKeyJWT.gatewayCredentialRuntime }}
{{- end }}
{{- end }}
storage:
  backend: {{ $storageBackend | quote }}
  allowManaged: {{ .Values.storage.allowManaged }}
  {{- if eq $storageBackend "sqlite" }}
  sqlite:
    path: /data/credentials.db
  {{- else if eq $storageBackend "postgres" }}
  postgres:
    dsnFile: /etc/storage-postgres/dsn
  {{- end }}
  encryption:
    kekFile: /etc/credentials/kek
    kekId: {{ .Values.storage.encryption.kekId | quote }}
{{- end -}}

{{- define "bridge.securityContext" -}}
runAsUser: 65532
runAsGroup: 65532
runAsNonRoot: true
readOnlyRootFilesystem: true
allowPrivilegeEscalation: false
seccompProfile:
  type: RuntimeDefault
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- /*
The sidecar runs as uid and gid 65532. Secret and ConfigMap volumes land root-owned
and 0440, and kubelet only chgrps them into the Pod when the spec sets fsGroup —
so the Gateway workload has to carry fsGroup: 65532 or the sidecar cannot open its
own KEK or DSN and dies with "invalid credential encryption key".
*/ -}}
{{- define "bridge.storageMounts" -}}
- name: credential-bridge-config
  mountPath: /etc/openshell
  readOnly: true
{{- if eq (include "bridge.storageBackend" .) "sqlite" }}
- name: credential-bridge-data
  mountPath: /data
{{- else if eq (include "bridge.storageBackend" .) "postgres" }}
- name: credential-bridge-postgres
  mountPath: /etc/storage-postgres
  readOnly: true
{{- end }}
- name: credential-bridge-kek
  mountPath: /etc/credentials
  readOnly: true
{{- /*
Its own directory, not a subPath under /etc/credentials: the runtime bind-mounts
each mountPath onto the rootfs in order, and a file inside another volume's
mountPath fails with "not a directory".
*/ -}}
{{- end -}}

{{- define "bridge.claimName" -}}
{{- default (printf "%s-data" (include "bridge.fullname" . | trunc 58 | trimSuffix "-")) .Values.storage.existingClaim -}}
{{- end -}}

{{- define "bridge.storageVolumes" -}}
- name: credential-bridge-config
  configMap:
    name: {{ include "bridge.configMapName" . }}
    # World-readable on purpose: fsGroup chgrp only covers Secret and ConfigMap
    # volumes kubelet owns, and the driver only ever reads it as config.
    defaultMode: 0444
{{- if eq (include "bridge.storageBackend" .) "sqlite" }}
- name: credential-bridge-data
  persistentVolumeClaim:
    claimName: {{ include "bridge.claimName" . | quote }}
{{- else if eq (include "bridge.storageBackend" .) "postgres" }}
- name: credential-bridge-postgres
  secret:
    secretName: {{ required "storage.postgres.existingSecret is required for storage.backend=postgres" .Values.storage.postgres.existingSecret | quote }}
    defaultMode: 0440
    items:
      - key: {{ .Values.storage.postgres.secretKey | quote }}
        path: dsn
{{- end }}
- name: credential-bridge-kek
  secret:
    secretName: {{ .Values.storage.encryption.existingSecret | quote }}
    defaultMode: 0440
    items:
      - key: {{ .Values.storage.encryption.secretKey | quote }}
        path: kek
{{- end -}}
