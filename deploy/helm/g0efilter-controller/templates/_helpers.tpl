{{- define "g0efilter-controller.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
The Deployment's selector labels are immutable and the topologySpreadConstraints and
webhook Service select on app.kubernetes.io/name, so this stays g0efilter-controller
unless explicitly overridden.
*/}}
{{- define "g0efilter-controller.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- include "g0efilter-controller.name" . | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "g0efilter-controller.selectorLabels" -}}
app.kubernetes.io/name: {{ include "g0efilter-controller.fullname" . }}
{{- end -}}

{{- define "g0efilter-controller.labels" -}}
{{ include "g0efilter-controller.selectorLabels" . }}
app.kubernetes.io/component: control-plane
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: g0efilter
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "g0efilter-controller.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "g0efilter-controller.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "g0efilter-controller.webhookServiceName" -}}
{{- if or .Values.nameOverride .Values.fullnameOverride -}}
{{- printf "%s-webhook" (include "g0efilter-controller.fullname" .) -}}
{{- else -}}
g0efilter-webhook
{{- end -}}
{{- end -}}

{{- define "g0efilter-controller.certSecretName" -}}
{{- if or .Values.nameOverride .Values.fullnameOverride -}}
{{- printf "%s-webhook-cert" (include "g0efilter-controller.fullname" .) -}}
{{- else -}}
g0efilter-webhook-cert
{{- end -}}
{{- end -}}

{{- define "g0efilter-controller.webhookConfigName" -}}
{{- if or .Values.nameOverride .Values.fullnameOverride -}}
{{- printf "%s-sidecar-injector" (include "g0efilter-controller.fullname" .) -}}
{{- else -}}
g0efilter-sidecar-injector
{{- end -}}
{{- end -}}

{{- define "g0efilter-controller.validate" -}}
{{- $source := .Values.webhook.certificate.source -}}
{{- if not (has $source (list "self-signed" "cert-manager")) -}}
{{- fail (printf "webhook.certificate.source must be self-signed or cert-manager, got %q" $source) -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled .Values.webhook.enabled (empty .Values.networkPolicy.apiServerCIDRs) -}}
{{- fail "networkPolicy.apiServerCIDRs must contain at least one API-server source CIDR when webhook network isolation is enabled" -}}
{{- end -}}
{{- end -}}

{{- define "g0efilter-controller.mandatoryName" -}}
{{- if or .Values.nameOverride .Values.fullnameOverride -}}
{{- printf "%s-mandatory" (include "g0efilter-controller.fullname" .) -}}
{{- else -}}
g0efilter-mandatory
{{- end -}}
{{- end -}}

{{/* A CEL list literal of the given strings, which the schema keeps free of quotes. */}}
{{- define "g0efilter-controller.celList" -}}
{{- $quoted := list -}}
{{- range . -}}
{{- $quoted = append $quoted (printf "'%s'" .) -}}
{{- end -}}
[{{ join ", " $quoted }}]
{{- end -}}

{{/* The first release whose agent enforces ENFORCE_FLOOR, as in deploy/mandatory. */}}
{{- define "g0efilter-controller.minimumSidecar" -}}
0.11.3
{{- end -}}

{{/*
Mandatory filtering rests on the webhook: without it, or with failurePolicy Ignore,
a pod could bring its own sidecar, which the admission policy cannot tell apart.
*/}}
{{- define "g0efilter-controller.validateMandatory" -}}
{{- if not .Values.webhook.enabled -}}
{{- fail "mandatory.enabled needs webhook.enabled: only the webhook's sidecar is accepted in a mandatory namespace" -}}
{{- end -}}
{{- if ne .Values.webhook.failurePolicy "Fail" -}}
{{- fail "mandatory.enabled needs webhook.failurePolicy Fail: with Ignore, an unreachable webhook would admit a pod's own sidecar" -}}
{{- end -}}
{{- /* The admission policy reads the sidecar's release from its tag, so it refuses any other form. */ -}}
{{- if .Values.sidecar.image -}}
{{- if not (regexMatch "^[^@]+:v[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}(@sha256:[0-9a-f]{64})?$" .Values.sidecar.image) -}}
{{- fail (printf "mandatory.enabled needs sidecar.image tagged with its release (vX.Y.Z, optionally @sha256:...), got %q" .Values.sidecar.image) -}}
{{- end -}}
{{- $release := regexReplaceAll "^[^@]+:v([0-9.]+)(@.*)?$" .Values.sidecar.image "${1}" -}}
{{- $minimum := include "g0efilter-controller.minimumSidecar" . -}}
{{- if not (semverCompare (printf ">=%s" $minimum) $release) -}}
{{- fail (printf "mandatory.enabled needs sidecar.image v%s or later, the first to enforce ENFORCE_FLOOR, got %q" $minimum .Values.sidecar.image) -}}
{{- end -}}
{{- end -}}
{{- if .Values.mandatory.allowedDigests -}}
{{- if not (has (regexFind "sha256:[0-9a-f]{64}$" .Values.sidecar.image) .Values.mandatory.allowedDigests) -}}
{{- fail (printf "mandatory.allowedDigests needs sidecar.image pinned to one of them (vX.Y.Z@sha256:...), got %q" .Values.sidecar.image) -}}
{{- end -}}
{{- end -}}
{{- $image := .Values.sidecar.image | default "docker.io/g0lab/g0efilter:" -}}
{{- $allowed := false -}}
{{- range .Values.mandatory.allowedImages -}}
{{- if hasPrefix (printf "%s:" .) $image -}}
{{- $allowed = true -}}
{{- end -}}
{{- end -}}
{{- if not $allowed -}}
{{- fail (printf "mandatory.allowedImages must include the repository of the injected sidecar image %q" $image) -}}
{{- end -}}
{{- end -}}
