{{- define "latchet.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "latchet.fullname" -}}
{{- $name := include "latchet.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "latchet.labels" -}}
app.kubernetes.io/name: {{ include "latchet.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "latchet.selectorLabels" -}}
app: {{ include "latchet.fullname" . }}
{{- end -}}

{{- define "latchet.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}

{{- define "latchet.configMapName" -}}
{{- if .Values.config.existingConfigMap -}}
{{- .Values.config.existingConfigMap -}}
{{- else -}}
{{- printf "%s-config" (include "latchet.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "latchet.stateSecretName" -}}
{{- if .Values.state.secretName -}}
{{- .Values.state.secretName -}}
{{- else -}}
{{- printf "%s-state" (include "latchet.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "latchet.stateMode" -}}
{{- if and (ne .Values.state.mode "statefulset") (ne .Values.state.mode "secret") -}}
{{- fail (printf "state.mode must be 'statefulset' or 'secret', got %q" .Values.state.mode) -}}
{{- end -}}
{{- .Values.state.mode -}}
{{- end -}}
