# Configuration

## Environment variables

| Variable | Description | Default |
| --- | --- | --- |
| `FILTER_MODE` | `https`, `dns`, or `dns-strict` | `https` |
| `POLICY_PATH` | Policy file. If unset, also checks `/app/policy/policy.yaml`. Never auto-created | `/app/policy.yaml` |
| `GRANTS_PATH` | Optional [grants file](policy.md#grants-file), written by an approval relay and read every second. Must differ from `POLICY_PATH` | unset |
| `HEALTH_SOCKET_PATH` | Optional absolute path where g0efilter also serves its health snapshot as a Unix socket, for an [approval relay](grants.md#relay). Put it in a directory only g0efilter and the relay mount. The probes keep using the abstract socket | unset |
| `DEFAULT_ACTION` | `deny` (allowlist) or `allow` (denylist). Policy file `default_action` wins when set | `deny` |
| `ENFORCE` | `block` or `audit` (dry-run: log would-be blocks, allow traffic) | `block` |
| `ENFORCE_FLOOR` | `block` to refuse any policy or setting that would stop blocking (audit, `default_action: allow`, learning mode): the agent will not start on one and keeps the previous policy on a reload. The controller's webhook sets it in [mandatory namespaces](kubernetes.md#mandatory-filtering) | unset |
| `LEARNING_MODE` | `true` to observe without blocking and auto-append seen domains/IPs to the policy | `false` |
| `ALLOWLIST_IPS` | Comma-separated allowed IPs/CIDRs (takes precedence over the policy file, which is then no longer watched) | unset |
| `ALLOWLIST_DOMAINS` | Comma-separated allowed domains (exact/wildcard/regex) | unset |
| `DENYLIST_IPS` | Comma-separated denied IPs/CIDRs (with `DEFAULT_ACTION=allow`) | unset |
| `DENYLIST_DOMAINS` | Comma-separated denied domains (with `DEFAULT_ACTION=allow`) | unset |
| `HTTP_PORT` | Local HTTP proxy port | `65080` |
| `HTTPS_PORT` | Local HTTPS proxy port | `65443` |
| `DNS_PORT` | Local DNS proxy port | `65053` |
| `DNS_UPSTREAMS` | Upstream DNS servers (comma-separated). Only needed to send external lookups somewhere other than the pod resolver | Pod resolver on Kubernetes, else `127.0.0.11:53` |
| `ALLOW_CLUSTER_RESOLVER` | In `https` mode, allows the workload's own resolvers on port 53 so DNS needs no policy rule: the pod's on Kubernetes, and under Docker the upstreams Docker's embedded resolver queries from the container's namespace | `true` |
| `DNS_HARDENING` | Anti-exfil checks in the DNS proxy: qname/label length caps, NULL and bulky-TXT answer rejection, per-source rate limiting | `true` |
| `DNS_RATE_QPS` | Sustained queries/sec. Redirected workloads share one budget | `50` |
| `DNS_RATE_BURST` | Hardening rate limiter: burst allowance per source | `100` |
| `DNS_BLOCKED_TTL` | TTL in seconds (1-86400) of the sinkhole answer to a refused lookup. Lower it so a client retries soon after a domain is allowed | `60` |
| `LOG_LEVEL` | TRACE, DEBUG, INFO, WARN, ERROR | `INFO` |
| `GOMEMLIMIT` | Go's soft memory limit. Unset, the agent sets it to three quarters of its container's memory limit, leaving the rest for memory Go does not count, such as socket buffers, and logs `startup.memory_limit`; with no container limit it sets none | unset |
| `LOG_FILE` | Optional path for a persistent log file, written instead of stdout. Rotates at 100 MB, keeping three backups (`.1` newest) | unset |
| `DECISION_LOG_FILE` | Optional JSON Lines file containing `ALLOWED`, `BLOCKED`, `AUDIT` and `POLICY` [decision records](policy.md#decision-records). Rotates like `LOG_FILE` | unset |
| `BRIDGE_INTERFACES` | Comma-separated bridge names or patterns whose forwarded egress is filtered, for example `docker0,br-*`. Traffic that stays on a listed bridge is not filtered | unset |
| `HOSTNAME` | Identifies this instance in logs, alerts and exported decisions | unset |
| `TENANT_ID` | Optional tenant identifier added to netfilter log events | unset |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP base URL (`http://` or `https://`) for [decision export](#export-decisions-with-opentelemetry); `/v1/logs` is appended. Export is off unless this or the logs endpoint is set | unset |
| `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` | Full OTLP logs URL, used as-is. Takes precedence over `OTEL_EXPORTER_OTLP_ENDPOINT` | unset |
| `OTEL_EXPORTER_OTLP_HEADERS` / `OTEL_EXPORTER_OTLP_LOGS_HEADERS` | Export request headers, such as an API key: `key1=value1,key2=value2`, values may be percent-encoded. The logs variant wins. Never logged | unset |
| `OTEL_EXPORTER_OTLP_PROTOCOL` / `OTEL_EXPORTER_OTLP_LOGS_PROTOCOL` | Only `http/json` is supported. Any other value disables export and logs an error at startup | `http/json` |
| `OTEL_EXPORTER_OTLP_TIMEOUT` / `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT` | Milliseconds allowed for each export, including retries. The logs variant wins | `10000` |
| `OTEL_SERVICE_NAME` | `service.name` of exported records | `g0efilter` |
| `OTEL_RESOURCE_ATTRIBUTES` | Extra resource attributes on exported records, `key1=value1,key2=value2` | unset |
| `NOTIFICATION_URLS` | Whitespace-separated [shoutrrr](https://shoutrrr.nickfedor.com/) URLs for blocked-traffic alerts | unset |
| `NOTIFICATION_BACKOFF_SECONDS` | Duplicate-alert backoff | `60` |
| `NOTIFICATION_IGNORE_DOMAINS` | Blocks that should not alert (see below) | unset |
| `METRICS_ADDR` | Serve Prometheus metrics on this address, e.g. `:9095` (unset = disabled) | unset |
| `KUBE_EVENTS` | Record the first denials as Kubernetes Events on the pod (needs a mounted ServiceAccount token and `create` on `events`) | `false` |
| `KUBE_EVENTS_MAX` | Maximum distinct denials recorded as Events per pod; `0` records none | `10` |
| `NFLOG_BUFSIZE` | Netfilter log buffer size | `96` |
| `NFLOG_QTHRESH` | Netfilter log queue threshold | `50` |
| `MAX_CONNECTIONS` | Max concurrent connections per listener; excess is held via backpressure (`0` = unlimited) | `4096` |
| `CONN_MAX_LIFETIME_MS` | Max connection lifetime in ms (a single deadline, not an idle timeout; `0` = none) | `600000` |

The four allowlist/denylist variables suit short static lists. Because they are
comma-delimited, use a policy file for regexes containing commas and for dynamic
policy. Kubernetes packaging always uses a ConfigMap-backed file.

On Kubernetes these are set for you. `EgressPolicy`'s
[`spec.sidecar`](kubernetes.md#sidecar-options) and the library chart's values both
map onto this table. They omit settings that would replace the rendered policy:
the allowlist/denylist variables, `DEFAULT_ACTION`, and `LEARNING_MODE`.

### Notifications

`NOTIFICATION_URLS` takes whitespace-separated service URLs in
[shoutrrr's format](https://shoutrrr.nickfedor.com/). Every service receives
each alert. A failure in one service does not stop the others.

These services are built in: `discord`, `generic` (webhooks), `gotify`, `ntfy`,
`pushover`, `slack`, `smtp`, `teams` and `telegram`. Use `generic` to reach
anything else that accepts a webhook. Each takes shoutrrr's options, except:

- `skiptlsverify`, under any spelling: the URLs carry tokens, so certificates are
  always verified.
- OAuth2 token refresh for `smtp` (`clientid`, `clientsecret`, `refreshtoken`,
  `tokenurl`, `scopes`). `auth=OAuth2` with a current access token as the
  password still works.
- Named templates for `generic`; `template=json` works.

A `teams` URL without its `host`, a `gotify` priority outside -2 to 10, or a
`discord` color above `0xFFFFFF` is refused at start rather than failing each
send.

A bad notification URL never stops the agent. Each URL with another scheme, or
one that fails to parse, is logged as `notification.target_invalid` and skipped;
the remaining services still alert. If no URL is usable, alerts are disabled and
`notification.config_invalid` is logged.

Earlier releases linked every shoutrrr service. When upgrading, check the agent
log for `notification.target_invalid` and move each skipped URL to a built-in
service or `generic`.

```sh
NOTIFICATION_URLS="ntfy://ntfy.sh/my-topic telegram://BOT_TOKEN@telegram?chats=CHAT_ID"
```

Whitespace separates URLs, never commas: Telegram lists its `chats` with commas.
These URLs embed a token, so keep them in a secret store rather than in a
manifest.

Notification traffic, including `smtp`, and its hostname lookup bypass the
filter, so the policy does not need to allow it. For the same reason, a service
that answers with a redirect is not followed: the send fails. Alerts go out from
a bounded queue; in a burst, those past it are dropped and logged as
`notification.dropped`.

`NOTIFICATION_IGNORE_DOMAINS` is a comma-separated list of blocks that should
not alert. The block is still enforced and logged.

| Entry | Matches |
| --- | --- |
| `example.com` | that destination |
| `*.example.com` | subdomains, not the base domain |
| `10.0.0.0/8`, `1.2.3.4` | destinations in the prefix or at the address |
| `multicast`, `loopback`, `link-local`, `private`, `unspecified` | destinations in that address class |
| `local` | any of the five classes above |
| `public` | anything `local` does not match |
| `ntp` | a host's clock sync: UDP to port 123 (TCP to 123 still alerts) |
| `default` | `local` and `ntp`: the noise every host makes |
| `port:3478` | destinations on that port, over any protocol; one port per entry. A blocked DNS lookup has no port, so it still alerts |
| `component:dns` | every block reported by that component |
| `ip-only` | blocks with no hostname, such as raw nflog verdicts |

`default` hides the routine noise every host makes, such as IPv6 neighbour
discovery on `ff02::` addresses and NTP retries. `ip-only` hides both, along
with every other block that has no hostname.

### Export decisions with OpenTelemetry

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to export decisions as OpenTelemetry log
records over OTLP/HTTP with JSON encoding. Every `BLOCKED`, `AUDIT` and
`ALLOWED` decision is exported except connections to allowlisted IPs
(`ALLOWED` with component `nflog`): those are too frequent to ship, so only
`DECISION_LOG_FILE` keeps them. The agent reads only the standard `OTEL_*`
variables in the table above.

Send them to an OpenTelemetry Collector, Grafana Alloy or any other OTLP/HTTP
receiver that accepts JSON, and forward from there to Loki, Elasticsearch,
Datadog or another backend. Metrics stay on the Prometheus endpoint set by
`METRICS_ADDR`. A Collector (the `otelcol-contrib` distribution, for the
Prometheus receiver) that takes both and prints them:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
  prometheus:
    config:
      scrape_configs:
        - job_name: g0efilter
          static_configs:
            - targets: ['g0efilter:9095']
exporters:
  debug: {}  # replace with your backend's exporter
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
    metrics:
      receivers: [prometheus]
      exporters: [debug]
```

```sh
# A Collector on the same host or network
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318

# A remote backend that needs an API key: always https
OTEL_EXPORTER_OTLP_ENDPOINT=https://otlp.example.com
OTEL_EXPORTER_OTLP_HEADERS=authorization=Bearer%20TOKEN
```

Each log record has the decision time, a severity from the log level, the event
name as its body, and the decision's fields as attributes prefixed `g0efilter.`,
for example `g0efilter.action`, `g0efilter.component`,
`g0efilter.destination_ip` and `g0efilter.reason`. The resource carries
`service.name`, `service.version` (the agent version), `host.name` (from
`HOSTNAME`) and any `OTEL_RESOURCE_ATTRIBUTES`.

Records are batched, up to 512 at a time or every second, through a queue of
2048 records. When the queue is full, new records are dropped rather than
slowing traffic. Network errors and HTTP 429, 502, 503 and 504 are retried with
backoff until the export timeout; any other failure drops the batch. A
`Retry-After` from the receiver also holds back later batches, for up to a
minute, while the queue absorbs new records. Redirects are not followed. Lost
records are counted in `g0efilter_otlp_dropped_records_total`, by `reason`:
`queue_full`, `export_failed`, or `rejected` when the receiver accepted the
batch but reported some records as rejected.

Lost records, warnings sent by the receiver, and success responses that are not
OTLP (a sign the endpoint is not a collector) are logged as warnings, each at
most once every 30 seconds with a count of the repeats it suppressed.

Export traffic bypasses the filter, as notification traffic does, so the policy
does not need to allow the endpoint. That makes the endpoint trusted
configuration. Use `https` whenever it leaves the host or cluster, and always
with headers that carry credentials; the agent warns at startup when headers
would be sent over plain `http`. Keep those headers in a secret store.

### Privileges

The agent starts and stays at uid/gid 65532. It needs only `NET_ADMIN`:

```yaml
cap_drop: [ALL]
cap_add: [NET_ADMIN]
```

The image sets `NET_ADMIN` as a file capability on `/app/g0efilter`, which
programs nftables directly over netlink. The image is built on distroless
`static`, which adds CA certificates and timezone data but no shell or package
manager, so it has no shell or `nft` binary.

The host needs Linux 5.6 or later. Every ruleset declares sets that match an
address, protocol and port range together, and older kernels reject them.

The container must still receive `NET_ADMIN` in its bounding set. Without it the
kernel fails closed with `exec /app/g0efilter: operation not permitted`.

`read_only: true`, `no-new-privileges` and Kubernetes'
`allowPrivilegeEscalation: false` are all supported and recommended. None of them
interfere with file capabilities.

Pod Security `baseline` excludes `NET_ADMIN`. A namespace that runs filtered
pods therefore needs the `privileged` label.

`g0efilter policy [path]` prints the active policy as a Kubernetes ConfigMap,
validating it first. `POLICY_CONFIGMAP` and `POD_NAMESPACE` set the emitted name and
namespace. The summary goes to stderr so stdout can be piped into `kubectl apply`.

To check a deployment's privileges without starting the filter:

```sh
docker run --rm --cap-drop=ALL --cap-add=NET_ADMIN docker.io/g0lab/g0efilter caps
kubectl exec <pod> -c g0efilter -- /app/g0efilter caps
```

It checks the capability state and nftables netlink access, exiting non-zero with a
remediation hint on failure.
