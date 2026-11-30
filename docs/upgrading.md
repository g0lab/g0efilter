# Upgrading

## From 0.10: dashboard removed

The dashboard, its `g0lab/g0efilter-dashboard` image and the
`g0efilter-dashboard` Helm chart are no longer published. Decisions are exported
over OpenTelemetry instead; see
[export decisions with OpenTelemetry](configuration.md#export-decisions-with-opentelemetry).

- **Dashboard deployments.** Uninstall the chart or remove the container. Its
  SQLite data is not migrated; keep the volume only if you still need the old
  records, then delete it.
- **Agent settings.** `DASHBOARD_HOST`, `DASHBOARD_API_KEY`,
  `DASHBOARD_QUEUE_SIZE`, `DASHBOARD_START_DELAY`, `ENABLE_REMOTE_UNBLOCK` and
  `UNBLOCK_POLL_INTERVAL` are ignored. Set `OTEL_EXPORTER_OTLP_ENDPOINT` (and
  `OTEL_EXPORTER_OTLP_HEADERS` for an API key) to export decisions.
- **Remote unblock.** Allow a destination by editing the policy file, ConfigMap
  or `EgressPolicy`; the agent reloads it live. [Learning mode](policy.md#learning-mode) can
  collect destinations for you.
- **Helm library chart.** Remove `dashboard` from your values: the schema
  rejects unknown keys. Use `otlp.endpoint` and `otlp.headersSecret`.
- **EgressPolicy.** `spec.sidecar.dashboard` is gone; use `spec.sidecar.otlp`.
  Apply the new CRDs, then remove `dashboard` from your manifests, because
  `kubectl apply` rejects the unknown field. Stored policies drop it when read.
- **Log files.** `LOG_FILE` and `DECISION_LOG_FILE` now rotate at 100 MB and keep
  three uncompressed backups (`.1` is the newest), with no age limit. Compressed
  backups from earlier versions (`*.log.gz`) are not cleaned up; delete them
  when you no longer need them. The terminal log format is unchanged.
- **Signature checks.** Releases are now signed by the reusable
  `release-build.yaml` workflow rather than `release.yaml`. If you pin the
  signer, for example with `cosign verify --certificate-identity` or an admission
  policy, update it; see [Verifying releases](verifying.md).
- **Agent image and user.** The agent image is built on distroless `static`
  instead of `scratch`, still with no shell. It runs as uid/gid 65532, the base's
  `nonroot` user, instead of 65534, and so do the Helm chart, the Kustomize
  component and the controller's sidecar. Give 65532 any volume the agent writes
  to, such as for `LOG_FILE`, `DECISION_LOG_FILE` or learning mode, or keep 65534
  with `runAsUser` and `runAsGroup` (`--user 65534:65534` outside Kubernetes).
