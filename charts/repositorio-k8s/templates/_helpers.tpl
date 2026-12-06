{{/*
Expand the name of the chart.
*/}}
{{- define "repositorio-k8s.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "repositorio-k8s.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "repositorio-k8s.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels (never used in immutable selectors).
*/}}
{{- define "repositorio-k8s.labels" -}}
helm.sh/chart: {{ include "repositorio-k8s.chart" . }}
{{ include "repositorio-k8s.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Selector labels shared across chart resources.
*/}}
{{- define "repositorio-k8s.selectorLabels" -}}
app.kubernetes.io/name: {{ include "repositorio-k8s.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Controller fullname, labels, selectorLabels, and ServiceAccount name.
*/}}
{{- define "repositorio-k8s.controller.fullname" -}}
{{- printf "%s-controller" (include "repositorio-k8s.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "repositorio-k8s.controller.labels" -}}
{{ include "repositorio-k8s.labels" . }}
app.kubernetes.io/component: controller
{{- end }}

{{- define "repositorio-k8s.controller.selectorLabels" -}}
{{ include "repositorio-k8s.selectorLabels" . }}
app.kubernetes.io/component: controller
{{- end }}

{{- define "repositorio-k8s.controller.serviceAccountName" -}}
{{- if .Values.controller.serviceAccount.create }}
{{- default (include "repositorio-k8s.controller.fullname" .) .Values.controller.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.controller.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Agent fullname, labels, selectorLabels, and ServiceAccount name.
*/}}
{{- define "repositorio-k8s.agent.fullname" -}}
{{- printf "%s-agent" (include "repositorio-k8s.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "repositorio-k8s.agent.labels" -}}
{{ include "repositorio-k8s.labels" . }}
app.kubernetes.io/component: agent
{{- end }}

{{- define "repositorio-k8s.agent.selectorLabels" -}}
{{ include "repositorio-k8s.selectorLabels" . }}
app.kubernetes.io/component: agent
{{- end }}

{{- define "repositorio-k8s.agent.serviceAccountName" -}}
{{- if .Values.agent.serviceAccount.create }}
{{- default (include "repositorio-k8s.agent.fullname" .) .Values.agent.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.agent.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
ConfigMap name.
*/}}
{{- define "repositorio-k8s.configMapName" -}}
{{- printf "%s-config" (include "repositorio-k8s.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Determine whether the chart should manage a credentials Secret.
*/}}
{{- define "repositorio-k8s.hasManagedSecret" -}}
{{- $hasInlineCreds := and (not (empty .Values.auth.user)) (not (empty .Values.auth.password)) -}}
{{- $hasInlineToken := or (not (empty .Values.auth.apiToken)) (not (empty .Values.auth.sessionToken)) -}}
{{- if and (empty .Values.auth.existingSecret) (or $hasInlineToken $hasInlineCreds) -}}
true
{{- end -}}
{{- end }}

{{/*
Resolve the Secret name used for Repositorio credentials.
*/}}
{{- define "repositorio-k8s.secretName" -}}
{{- if .Values.auth.existingSecret -}}
{{- .Values.auth.existingSecret -}}
{{- else if eq (include "repositorio-k8s.hasManagedSecret" .) "true" -}}
{{- printf "%s-credentials" (include "repositorio-k8s.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{/*
Determine whether containers should mount credentials via envFrom secretRef.
*/}}
{{- define "repositorio-k8s.useEnvFromSecret" -}}
{{- if and (not .Values.auth.tokenFile.enabled) (not (empty (include "repositorio-k8s.secretName" .))) -}}
true
{{- end -}}
{{- end }}

{{/*
Resolve the Secret name to mount when tokenFile mode is enabled.
*/}}
{{- define "repositorio-k8s.tokenFileSecretName" -}}
{{- if .Values.auth.tokenFile.enabled -}}
{{- if .Values.auth.tokenFile.secretName -}}
{{- .Values.auth.tokenFile.secretName -}}
{{- else if .Values.auth.existingSecret -}}
{{- .Values.auth.existingSecret -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Resolve the REPOSITORIO_TOKEN_FILE path inside containers.
*/}}
{{- define "repositorio-k8s.tokenFilePath" -}}
{{- if .Values.auth.tokenFile.path -}}
{{- .Values.auth.tokenFile.path -}}
{{- else -}}
{{- printf "%s/%s" (trimSuffix "/" .Values.auth.tokenFile.mountPath) .Values.auth.tokenFile.secretKey -}}
{{- end -}}
{{- end }}

{{/*
Resolve container image reference.
*/}}
{{- define "repositorio-k8s.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end }}

{{/*
Determine whether the HTTP health probe server is enabled.
*/}}
{{- define "repositorio-k8s.healthEnabled" -}}
{{- if ne (lower (trim (toString .Values.repositorio.healthAddr))) "disabled" -}}
true
{{- end -}}
{{- end }}

{{/*
Extract numeric health port from repositorio.healthAddr.
*/}}
{{- define "repositorio-k8s.healthPort" -}}
{{- $addr := trim (toString .Values.repositorio.healthAddr) -}}
{{- if contains ":" $addr -}}
{{- $port := splitList ":" $addr | last | trim -}}
{{- if $port -}}
{{- $port -}}
{{- else -}}
8081
{{- end -}}
{{- else -}}
8081
{{- end -}}
{{- end }}
