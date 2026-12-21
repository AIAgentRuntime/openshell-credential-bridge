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

{{- define "bridge.readerBackend" -}}
{{- $reader := .Values.reader | default dict -}}
{{- $reader.backend | default "vault" -}}
{{- end -}}

{{- define "bridge.storageBackend" -}}
{{- $storage := .Values.storage | default dict -}}
{{- $storage.backend | default "sqlite" -}}
{{- end -}}

{{- define "bridge.config" -}}
{{- $readerBackend := include "bridge.readerBackend" . -}}
{{- $storageBackend := include "bridge.storageBackend" . -}}
{{- $broker := .Values.broker | default dict -}}
{{- $brokerEnabled := $broker.enabled | default false -}}
{{- $bindings := $broker.bindings | default dict }}
{{- $policyOnly := not (empty .Values.tenant.workspaces) }}
{{- if $policyOnly }}
{{- if or (not $brokerEnabled) $bindings .Values.tenant.admin.existingSecret $broker.existingSecret }}
{{- fail "tenant.workspaces requires broker.enabled without broker.bindings or management tokens" }}
{{- end }}
{{- range .Values.tenant.workspaces }}
{{- if hasKey $bindings .workspace }}{{ fail "duplicate tenant workspace" }}{{ end }}
{{- $_ := set $bindings .workspace (dict "sa" .sa "role" .role) }}
{{- end }}
{{- end }}
{{- if $brokerEnabled }}
{{- if and (not $policyOnly) (not .Values.tenant.admin.existingSecret) }}
{{- fail "tenant.admin.existingSecret is required when broker.enabled is true" }}
{{- end }}
{{- if and .Values.privateKeyJWT.enabled (not $policyOnly) }}
{{- fail "broker privateKeyJWT requires explicit policyOnly mode (tenant.workspaces)" }}
{{- end }}
{{- if ne $readerBackend "vault" }}
{{- fail "broker.enabled requires reader.backend=vault" }}
{{- end }}
{{- if .Values.vault.auth.roles }}
{{- fail "vault.auth.roles must be empty when broker.enabled is true" }}
{{- end }}
{{- if or (not $bindings) (gt (len $bindings) 256) }}
{{- fail "broker.enabled requires 1-256 approved bindings" }}
{{- end }}
{{- range $workspace, $binding := $bindings }}
{{- if or (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $workspace)) (gt (len $workspace) 63) }}
{{- fail (printf "broker.bindings key %q must be a DNS label (workspace and target namespace)" $workspace) }}
{{- end }}
{{- if not $binding.sa }}
{{- fail (printf "broker.bindings.%s.sa is required" $workspace) }}
{{- end }}
{{- if not $binding.role }}
{{- fail (printf "broker.bindings.%s.role is required" $workspace) }}
{{- end }}
{{- end }}
{{- end }}
{{- if eq $readerBackend "files" }}
reader:
  backend: files
  files:
    mountRoots:
      {{- toYaml .Values.reader.files.mountRoots | nindent 6 }}
    mappings:
      {{- toYaml .Values.reader.files.mappings | nindent 6 }}
{{- end }}
vault:
  {{- if or (not $brokerEnabled) .Values.privateKeyJWT.enabled .Values.activeHCV.enabled }}
  allowedPrefixes:
    {{- toYaml .Values.vault.allowedPrefixes | nindent 4 }}
  {{- end }}
  {{- with .Values.vault.writeAllowedPrefixes }}
  writeAllowedPrefixes:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- if eq $readerBackend "vault" }}
  address: {{ required "vault.address is required for reader.backend=vault" .Values.vault.address | quote }}
  namespace: {{ .Values.vault.namespace | quote }}
  auth:
    method: kubernetes
    mount: {{ .Values.vault.auth.mount | quote }}
    {{- if $brokerEnabled }}
    # Broker mode mints per-workspace tokens; no single Gateway role logs in.
    role: {{ .Values.vault.auth.role | default "broker-disabled-default" | quote }}
    {{- else }}
    role: {{ required "vault.auth.role is required for reader.backend=vault" .Values.vault.auth.role | quote }}
    {{- end }}
    # Only static mode reads a projected Gateway JWT for Vault login.
    jwtPath: /var/run/secrets/credential-bridge/token
    {{- with .Values.vault.auth.roles }}
    roles:
      {{- range $workspace, $role := . }}
      {{ $workspace | quote }}: {{ $role | quote }}
      {{- end }}
    {{- end }}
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
  {{- end }}
{{- if $brokerEnabled }}
broker:
  enabled: true
  policyOnly: {{ $policyOnly }}
  requestTTL: {{ $broker.requestTTL | default "0s" | quote }}
  staleIfError: {{ $broker.staleIfError | default "0s" | quote }}
  audience: {{ $broker.audience | default "vault" | quote }}
  bindings:
    {{- range $workspace, $binding := $bindings }}
    {{ $workspace | quote }}:
      sa: {{ $binding.sa | quote }}
      role: {{ $binding.role | quote }}
    {{- end }}

  {{- if $broker.existingSecret }}
  tokenDirectory: /etc/ocb-workspaces
  {{- end }}
{{- end }}
server:
  logLevel: {{ .Values.driver.logLevel | quote }}
  socketPath: /run/openshell/credential-bridge.sock
  metricsAddress: {{ .Values.driver.metricsAddress | quote }}
  {{- if and (eq $readerBackend "vault") .Values.tenant.admin.existingSecret }}
  adminAddress: {{ .Values.tenant.admin.address | quote }}
  adminTokenFile: /etc/credentials-admin/token
  {{- end }}
cache:
  ttl: {{ .Values.cache.ttl | quote }}
  maxEntries: {{ .Values.cache.maxEntries }}
{{- if or .Values.privateKeyJWT.enabled .Values.vaultInject.enabled .Values.activeHCV.enabled }}
{{- if not .Values.gatewayClient.existingSecret }}
{{- fail "gatewayClient.existingSecret is required when privateKeyJWT.enabled or vaultInject.enabled is true" }}
{{- end }}
{{- if not .Values.gateway.fsGroup }}
{{- fail "gateway.fsGroup is required with gatewayClient.existingSecret so the nonroot Bridge can read 0440 TLS files" }}
{{- end }}
{{- if and .Values.gatewayClient.serverCA.existingSecret .Values.gatewayClient.serverCA.existingConfigMap }}
{{- fail "gatewayClient.serverCA.existingSecret and existingConfigMap are mutually exclusive" }}
{{- end }}
{{- $gatewayMount := trimSuffix "/" .Values.gatewayClient.mountPath }}
{{- $serverCAMount := "/run/secrets/gateway-server-ca" }}
gateway:
  target: {{ .Values.gatewayClient.target | quote }}
  caFile: {{ if or .Values.gatewayClient.serverCA.existingSecret .Values.gatewayClient.serverCA.existingConfigMap }}{{ printf "%s/ca.crt" $serverCAMount | quote }}{{ else }}{{ printf "%s/ca.crt" $gatewayMount | quote }}{{ end }}
  clientCertFile: {{ printf "%s/tls.crt" $gatewayMount | quote }}
  clientKeyFile: {{ printf "%s/tls.key" $gatewayMount | quote }}
  serverName: {{ .Values.gatewayClient.serverName | quote }}
  timeout: {{ .Values.gatewayClient.timeout | quote }}
{{- if .Values.activeHCV.enabled }}
{{- if or (not $brokerEnabled) (not $policyOnly) .Values.vaultInject.enabled }}
{{- fail "activeHCV requires policy-only broker and vaultInject disabled" }}
{{- end }}
activeHCV:
  enabled: true
  pollInterval: {{ .Values.activeHCV.pollInterval | quote }}
{{- end }}
{{- if .Values.privateKeyJWT.enabled }}
privateKeyJWT:
  enabled: true
  gatewayCredentialDriver: {{ .Values.privateKeyJWT.gatewayCredentialDriver | quote }}
  gatewayCredentialRuntime: {{ .Values.privateKeyJWT.gatewayCredentialRuntime }}
  providerPollInterval: {{ .Values.privateKeyJWT.providerPollInterval | quote }}
{{- end }}
{{- if .Values.vaultInject.enabled }}
vaultInject:
  enabled: true
{{- end }}
{{- end }}
storage:
  # The store is the source of truth for the Identity Manager across restarts
  # (docs/identity-manager-design.md), so files mode keeps the configured
  # backend rather than falling back to memory and losing every mapping.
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
own KEK, DSN or admin token and dies with "invalid credential encryption key".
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
{{- if and (eq (include "bridge.readerBackend" .) "vault") .Values.tenant.admin.existingSecret }}
- name: credential-bridge-admin-token
  mountPath: /etc/credentials-admin
  readOnly: true
{{- end }}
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
{{- if and (eq (include "bridge.readerBackend" .) "vault") .Values.tenant.admin.existingSecret }}
- name: credential-bridge-admin-token
  secret:
    secretName: {{ .Values.tenant.admin.existingSecret | quote }}
    defaultMode: 0400
    items:
      # The key name must match server.adminTokenFile below: the driver reads
      # that one path and fails closed when it is absent.
      - key: {{ .Values.tenant.admin.tokenKey | quote }}
        path: token
{{- end }}
{{- end -}}
