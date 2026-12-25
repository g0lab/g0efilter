# Upgrading

## From 0.11.5: settings now refused or honoured

- **EgressPolicy.** A `podSelector` with an operator Kubernetes does not know is
  refused; one such policy used to stop every pod in its namespace being admitted.
  Operators are `In`, `NotIn`, `Exists` and `DoesNotExist`, spelled exactly; list the
  ones in use before upgrading:

  ```sh
  kubectl get egresspolicies -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}: {.spec.podSelector.matchExpressions[*].operator}{"\n"}{end}'
  ```

  A
  `dns.upstreams` entry the sidecar would refuse now leaves the policy not Ready even
  with the validating webhook off.
- **Controller chart.** With `mandatory.enabled`, `sidecar.image` must be tagged
  `vX.Y.Z`, optionally with `@sha256:...`: the admission policy already refused the
  pods any other form produced. The release must also be 0.11.3 or later.
- **Mandatory filtering.** The admission policy now also requires the sidecar to drop
  `ALL`, add `NET_ADMIN`, keep its startup probe and mount its policy at `/app/policy`.
  The webhook's sidecar always did. New and optional, `mandatory.allowedDigests` lists
  the only sidecar digests admitted; see
  [mandatory filtering](kubernetes.md#mandatory-filtering).
- **Policy ConfigMaps.** The controller no longer overwrites a ConfigMap of the name it
  needs that it did not make. The policy goes not Ready with reason
  `ConfigMapConflict` until you rename or delete that ConfigMap.
- **Workload capabilities.** The webhook refuses a pod, or a debug container, that adds
  `SYS_ADMIN`, `BPF`, `SYS_MODULE` or `SYS_RAWIO`, as it does `NET_ADMIN`: each could
  be used to get round the filter. Remove the capability, or run that pod unfiltered.
- **Controller deployment.** Both installs now add a PodDisruptionBudget, the chart
  only with more than one replica, and the controller's RBAC loses verbs it never used.
- **HTTP keep-alive.** Each plain HTTP request on an open connection now meets the
  policy in force, not the one the connection opened under. The first request, or TLS
  handshake, on a connection opened just before a change does too. A change that restarts the
  filter services, such as a denylist edit, closes idle HTTP connections at their next
  request; clients reconnect.
- **Policy typos.** A key g0efilter does not know is still ignored, and now logged as
  `policy.unknown_keys`.
- **One policy document.** A policy file holding a second YAML document is refused; all
  but the first used to be ignored. Merge them into one.
- **International wildcards.** A wildcard entry written with non-ASCII letters now
  matches the subdomains it names. It matched nothing before, so an allowlist blocked
  them and a denylist let them through.
- **Audit and learning modes.** Cleartext HTTP/2 on port 80, such as gRPC, passes
  whole instead of being cut off after it was logged as passed.
- **Kubernetes Events.** `KUBE_EVENTS_MAX=0` records none, as documented; it used to
  mean the default of 10.
- **Silent upstreams.** An allowed connection whose destination closes without sending
  a byte is logged as `https.dst_conn_no_response` or `http.dst_conn_no_response`.
- **Grants.** The relay refuses to start on a `RELAY_MAX_MINUTES` that is not a whole
  number, and the MCP server and `request` on a `RELAY_WAIT` with no unit (`120`, not
  `120s`); each used to mean the default. The approval service refuses a `maxMinutes`,
  `maxPending` or `maxPerHour` below 1, a workload's own `maxMinutes` included; 0 used
  to mean the default.
- **GitHub Action.** On a GitHub-hosted runner in GitHub's egress proxy trial, setup
  restores direct DNS; `restore-direct-dns: false` leaves the runner alone. A release
  image that cannot be pulled now fails the step rather than running `:latest`. See
  [GitHub Actions](github-actions.md).

## From 0.11: tighter defaults

- **Loopback.** Traffic to the workload's own addresses is allowed by where it
  goes after any NAT, not by the interface it first took, so loopback traffic a
  NAT rule sends to another host now meets the policy. In `https` mode, a local
  service on port 80 or 443, such as another container in the pod, is reached
  directly; the proxies refused it unless the policy named it.
- **Notification URLs.** The agent now sends alerts itself rather than through
  shoutrrr, with the same URL format. It refuses `skiptlsverify` under any
  spelling, OAuth2 token refresh for `smtp`, and named templates for `generic`; a
  refused URL is logged as `notification.target_invalid` and skipped, as before.
  A service that answers with a redirect is no longer followed: the send fails.
  In a burst, alerts past a bounded queue are dropped and logged as
  `notification.dropped`. See [notifications](configuration.md#notifications).
- **dns-strict.** Only the query's own answers open addresses, and
  special-purpose addresses such as `169.254.169.254` or loopback open only if
  the IP allowlist covers them; see [DNS-strict mode](modes.md#dns-strict-mode).
  Refusals are logged as `dns.resolved_ip_refused`. A later, shorter answer for
  an address no longer cuts short the entry another answer opened.
- **Grants files.** A grants file may carry `validUntil`. The relay sets it to the
  expiry of the grant set it last verified, and g0efilter withdraws the file's
  grants once it passes, even if the relay has stopped: within five minutes of
  the relay's last sync. Files without it behave as before. A grant withdrawn
  this way logs `policy.grant_expired` with `valid_until`. In dns-strict, an
  answer that only grants allow carries a TTL no longer than that.
- **Grant relay.** The relay reports a grant in force only while g0efilter is
  ready, its DNS proxy is listening and it reports the relay's file, rechecked
  every 10 seconds. Its local HTTP API refuses cross-origin browser requests
  (403).
- **Approval service.** It stops, logging `grants.state_uncertain`, if it cannot
  sync its state directory after saving, so the restart reads back whether the
  last decision was kept. A failed webhook is logged by scheme and host only.
- **Kubernetes DNS.** In `dns` and `dns-strict`, a pod could not resolve an
  allowed external name without a trailing dot: its first, search-domain form was
  sinkholed and the resolver stopped there. The proxy now answers that form
  `NXDOMAIN`, and no longer logs or alerts on it.
- **DNS forwarding.** Client EDNS options are no longer forwarded upstream, and
  the advertised payload is capped at 1232 bytes. `NOTIFY` is answered `NOTIMP`,
  and a query with more than one OPT record `FORMERR` (RFC 6891).
- **Policy entries.** A domain entry made only of `*` labels (`*`, `*.*`) and an
  IPv4-mapped IP entry (`::ffff:192.0.2.1`) are refused. Before, `*` opened a
  default-deny policy to every name, and a mapped entry stopped the whole ruleset
  applying. Use `default_action: allow`, or audit or learning mode, in place of
  `*`, and the IPv4 form of a mapped address. A refused policy fails startup, and
  on reload the previous policy stays in force. The controller refuses both too.
- **HTTP requests.** In `https` mode a request naming an absolute URI or
  `CONNECT` is decided on that target's host, which is what a server routes it
  by, rather than its `Host` header. A request that does not parse as HTTP/1.1,
  such as one with two `Host` headers or other traffic on port 80, is blocked
  (`reason=parse-failed`) before any connection opens, under
  `default_action: allow` too; audit and learning modes still pass it. A refused
  request on a kept-alive connection now closes it only once the requests ahead
  of it are answered, where it half-closed towards the server at once.
- **Mandatory admission.** A capability drop counts only under its plain name
  (`NET_RAW`, `ALL`), as Kubernetes writes them; `CAP_NET_RAW` or `CAP_ALL` no
  longer satisfies the policy, and the webhook adds the plain drop. The sidecar
  image must be tagged with this release or later (`vX.Y.Z`, optionally
  `@sha256:...`), since earlier agents ignore `ENFORCE_FLOOR`: a sidecar pinned
  by digest alone, by `latest`, or to an older release is refused.
- **Memory.** Where its container has a memory limit, the agent sets Go's soft
  limit to three quarters of it unless `GOMEMLIMIT` is set, so a burst makes it
  collect garbage harder before the kernel would kill it. The sidecar's limit
  rises from 64Mi to 128Mi in Helm, Kustomize and the webhook (the request stays
  32Mi): in `https` mode the kernel's socket buffers for the proxied traffic count
  against it, and fast downloads alone could take it past 64Mi.
- **Proxy ports.** The active mode's proxy ports take only traffic g0efilter
  redirected or that arrives on loopback; anything sent straight to them from
  another host is dropped. Using the agent as a resolver for other hosts no
  longer works.
- **Kubernetes webhook.** Injection drops `NET_RAW` and `NET_ADMIN` from workload
  containers, and refuses a pod with a privileged container or one that adds
  them. The Helm chart and Kustomize component cannot change your containers:
  drop both yourself; see [Kubernetes](kubernetes.md).
- **Shared process namespaces.** The webhook refuses a pod that adds `SYS_PTRACE`
  when it shares its process namespace (`shareProcessNamespace` or `hostPID`),
  and `kubectl debug --profile=general` in such a pod; use `--profile=baseline`
  or `--profile=restricted`. A pod the webhook skips, or no policy selects, is
  now admitted only once the webhook has read its namespace.
- **Mandatory filtering (new, opt-in).** On Kubernetes 1.30 or later, set
  `mandatory.enabled=true` or `kubectl apply -k deploy/mandatory`, then label
  namespaces `g0efilter.g0lab.com/mandatory=true`; see
  [mandatory filtering](kubernetes.md#mandatory-filtering).
- **GitHub Action image.** The Action now runs the release of the commit it is
  pinned to (`VERSION`): a commit pin used to follow `:latest`. `@v0` and `@main`
  still follow the newest release; set `image: docker.io/g0lab/g0efilter:latest`
  to follow the floating tag whatever the pin. Its post step also prints the
  filter's warnings and errors to the job log.
- **GitHub Action alerts.** In `dns` and `dns-strict`, an alert to a host the
  allowlist did not name was lost (`notification.post_failed`, a dial to
  `0.0.0.0`): the agent asked systemd-resolved, whose forwards met the policy.
  It now asks the runner's upstream resolvers directly, so an `allowed-domains`
  entry kept only for an alert service can go. Loopback nameservers are no
  longer used as upstreams, and setup fails in those modes when the runner names
  no other.
- **GitHub Action lockdown.** `lockdown-runner` now also hands the filter's policy
  to root before disabling `sudo`. A later step could rewrite it, and the filter
  applied the change within seconds.
- **GitHub Action baseline.** In `https` and `dns-strict`, the runner's resolvers
  and Azure's platform addresses are open only on the ports they serve, not every
  port: see [GitHub Actions](github-actions.md#inputs). A job that reached another
  port on one of them needs it in `allowed-ips` (`tcp/168.63.129.16:8080`).
- **DNS under Docker.** Where the host's resolver is not a loopback stub, Docker's
  embedded resolver forwards from the container's own namespace. In `https` mode
  those lookups were blocked: the agent now allows the upstreams Docker records
  for it, on port 53 only (`ALLOW_CLUSTER_RESOLVER`). In `dns` and `dns-strict`
  they looped back through the proxy and failed: the proxy now sends them to
  those upstreams itself, still filtered, so each such lookup is logged twice,
  once from the workload and once from Docker's resolver.
- **Helm 4.** `--post-renderer` now takes only a plugin name; pipe
  `helm template` through `deploy/helm/post-renderer.sh` instead; see
  [Helm post-renderer](kubernetes.md#helm-post-renderer).
- **Releases.** A release appears on GitHub only once every asset is uploaded,
  signed and checked; the images' `vN` and `latest` tags and the Helm index move
  after that. Archives are now reproducible (each member stamped with the commit
  time, owned by 0:0), so their checksums differ from earlier releases' even
  where the contents match; see [Verifying releases](verifying.md).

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
