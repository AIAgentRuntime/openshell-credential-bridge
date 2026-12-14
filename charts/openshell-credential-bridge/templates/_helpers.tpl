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

{{- define "bridge.caConfigMapName" -}}
{{- if .Values.vault.tls.caPEM -}}
{{- printf "%s-vault-ca" (include "bridge.fullname" .) -}}
{{- else -}}
{{- .Values.vault.tls.existingConfigMap -}}
{{- end -}}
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
  allowedPrefixes:
    {{- toYaml .Values.vault.allowedPrefixes | nindent 4 }}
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
    role: {{ required "vault.auth.role is required for reader.backend=vault" .Values.vault.auth.role | quote }}
    jwtPath: /var/run/secrets/credential-bridge/token
    {{- with .Values.vault.auth.roles }}
    roles:
      {{- range $workspace, $role := . }}
      {{ $workspace }}: {{ $role | quote }}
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
server:
  logLevel: {{ .Values.driver.logLevel | quote }}
  socketPath: /run/openshell/credential-bridge.sock
  metricsAddress: {{ .Values.driver.metricsAddress | quote }}
cache:
  ttl: {{ .Values.cache.ttl | quote }}
  maxEntries: {{ .Values.cache.maxEntries }}
{{- if .Values.privateKeyJWT.profiles }}
gateway:
  target: {{ .Values.gatewayClient.target | quote }}
  caFile: {{ .Values.gatewayClient.caFile | quote }}
  clientCertFile: {{ .Values.gatewayClient.clientCertFile | quote }}
  clientKeyFile: {{ .Values.gatewayClient.clientKeyFile | quote }}
  serverName: {{ .Values.gatewayClient.serverName | quote }}
  timeout: {{ .Values.gatewayClient.timeout | quote }}
privateKeyJWT:
  gatewayCredentialDriver: {{ .Values.privateKeyJWT.gatewayCredentialDriver | quote }}
  gatewayCredentialRuntime: {{ .Values.privateKeyJWT.gatewayCredentialRuntime }}
  profiles:
    {{- toYaml .Values.privateKeyJWT.profiles | nindent 4 }}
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
{{- end -}}

{{- define "bridge.claimName" -}}
{{- default (printf "%s-data" (include "bridge.fullname" . | trunc 58 | trimSuffix "-")) .Values.storage.existingClaim -}}
{{- end -}}

{{- define "bridge.storageVolumes" -}}
- name: credential-bridge-config
  configMap:
    name: {{ include "bridge.configMapName" . }}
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
