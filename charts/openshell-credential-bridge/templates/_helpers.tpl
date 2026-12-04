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

{{- define "bridge.config" -}}
vault:
  address: {{ .Values.vault.address | quote }}
  namespace: {{ .Values.vault.namespace | quote }}
  allowedPrefixes:
    {{- toYaml .Values.vault.allowedPrefixes | nindent 4 }}
  auth:
    method: kubernetes
    mount: {{ .Values.vault.auth.mount | quote }}
    role: {{ .Values.vault.auth.role | quote }}
    jwtPath: /var/run/secrets/credential-bridge/token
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
server:
  logLevel: {{ .Values.driver.logLevel | quote }}
  socketPath: /run/openshell/credential-bridge.sock
  metricsAddress: {{ .Values.driver.metricsAddress | quote }}
cache:
  ttl: {{ .Values.cache.ttl | quote }}
  maxEntries: {{ .Values.cache.maxEntries }}
storage:
  backend: sqlite
  allowManaged: {{ .Values.storage.allowManaged }}
  sqlite:
    path: /data/credentials.db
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
- name: credential-bridge-data
  mountPath: /data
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
- name: credential-bridge-data
  persistentVolumeClaim:
    claimName: {{ include "bridge.claimName" . | quote }}
- name: credential-bridge-kek
  secret:
    secretName: {{ .Values.storage.encryption.existingSecret | quote }}
    defaultMode: 0440
    items:
      - key: {{ .Values.storage.encryption.secretKey | quote }}
        path: kek
{{- end -}}
