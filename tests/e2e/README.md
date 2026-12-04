# End-to-end tests

These Go tests drive real containers through Testcontainers and require Docker
with the Compose plugin.

This separate Go module keeps Testcontainers dependencies out of shipped modules.

Traffic goes to hosts the project controls rather than third-party sites, so
changes or rate limits on those sites do not affect the suite. It still needs
Cloudflare and outbound internet access. Each host serves the same static page
from a Cloudflare Worker:

| Host | Role |
| --- | --- |
| `probe.g0lab.com` | the allowed domain in the baseline policy |
| `www.probe.g0lab.com`, `api.probe.g0lab.com` | subdomains for the wildcard and regex phases |
| `denied.g0lab.com` | the blocked domain; some phases allow-list and fetch it |
| `unlisted.g0lab.com` | a domain no policy names, for `default_action: allow` |

IP phases use Cloudflare's resolvers (`1.1.1.1`, `1.0.0.1`, `one.one.one.one`).

## Running

```sh
cd tests/e2e
E2E_FILTER_MODE=https       go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
E2E_FILTER_MODE=dns         go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
E2E_FILTER_MODE=dns-strict  go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
```

To run on a Docker host with nothing else installed, `scripts/test-e2e.sh` runs
the suite from a container built from `Containerfile.runner`: Go as
`Containerfile.agent` pins it, the Docker CLI with Compose and Buildx, `kubectl`
and `helm`. It takes a mode, or `all` for each in turn; the rest goes to
`go test`, and the other variables under [Environment](#environment) pass through:

```sh
scripts/test-e2e.sh all
scripts/test-e2e.sh dns-strict -run '^TestPhase24'
E2E_K8S=true scripts/test-e2e.sh https -run 'TestPhase18Kubernetes|TestPhase19KubernetesWorkload'
```

The harness hands Docker host paths as bind sources, so the script mounts the
repository and a fresh temporary directory at their host paths, uses host
networking, and runs as the caller so nothing is left owned by root. It needs the
daemon on `/var/run/docker.sock`, not rootless Docker; Go's caches stay in
`~/.cache/g0efilter-e2e`.

Each run covers one filter mode; suites that do not apply to it skip. Full
coverage means all three, which is how CI runs them:

| Mode | Suites |
| --- | --- |
| every mode | shared phases, learning, resources, load, notifications, resilience, clean shutdown, production image |
| `https` | adds IPv6, audit, images, IP port constraints |
| `dns` | adds IP allowlist |
| `dns-strict` | adds dns-strict enforcement, IP allowlist, IP/domain port constraints, grant requests, answer integrity |

The suite builds `g0efilter:test` and `g0efilter:production` from the repository
source when they are missing, so a fresh clone needs no separate step. It will not
rebuild an existing image, so rebuild explicitly after changing agent code:

```sh
cd tests/e2e
E2E_BUILD=force go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
```

Always pass `-count=1`: these tests drive external container state and must
never be served from the test result cache. Keep `-parallel=1` for full runs so
container-heavy suites do not distort each other's resource and load checks.

Select individual suites with `-run`:

```sh
E2E_FILTER_MODE=dns-strict go test -count=1 -v -run '^TestPhase09DNSStrict$' .
E2E_FILTER_MODE=https      go test -count=1 -v -run '^TestSharedBehaviour/Phase05OTLPExport$' .
```

## Production image

`g0efilter:test` adds a shell and `nft` so phases can inspect the agent and its
ruleset. `g0efilter:production` is the shipped distroless image: phase 15 checks its
file capabilities, including that `/app/g0efilter-grants` starts with none, and
phase 23 runs it as the sidecar in every mode. Phase 23
asserts only through traffic, agent logs, the notification sink and
`/app/g0efilter healthcheck`, because harness helpers that exec `sh`, `cat` or
`nft` in the agent cannot run against it.

## Grant requests

Phase 24 runs only in `dns-strict`, the one mode that enforces grants. It runs a
relay from `g0efilter:production`, with `/app/g0efilter-grants` as its
entrypoint and no capabilities, in the agent's network namespace, as a pod's
containers share one, and the approval service in its own, which the relay
reaches by name through the filter. The workload asks the relay, the test
approves, denies and revokes on the admin socket, and asserts the agent applies
each grant in place and withdraws it.

## DNS-strict answers

Phase 25 runs only in `dns-strict`. It makes `internal/dnsfixture`, a
standard-library DNS and HTTP server the harness builds and runs from the sink's
busybox image, the agent's upstream, and asserts which answer records open the
filter: the query's own and its CNAME chain's, never an off-chain record or a
loopback or link-local address unless the IP allowlist names it. It also checks
that the DNS proxy drops a query sent straight to its port from another container,
against a second fixture in the agent's namespace on an unguarded port.

## Docker's resolver

Phase 26 runs in every mode. It gives the agent its own resolver (`9.9.9.9`,
through `compose.agent-dns.yaml`), which makes Docker's embedded resolver forward
from the container's network namespace on any host, as it does wherever the host's
resolver is not a loopback stub. Names must still resolve and filter as usual,
and Docker's own names (an alias only it knows) through `127.0.0.11`. In `https`
mode the agent must allow that upstream on port 53 alone, so DNS-over-HTTPS to it
stays blocked; in the DNS modes the proxy must send Docker's forwards to it rather
than loop them back through `127.0.0.11`.

## Kubernetes phases

Phases 18 and 19 run against a real k3s cluster started by Testcontainers. They
are opt-in because the cluster container is privileged and slower than the
compose stack:

```sh
cd tests/e2e
E2E_K8S=true E2E_FILTER_MODE=https go test -count=1 -v -p 1 \
  -run 'TestPhase18Kubernetes|TestPhase19KubernetesWorkload' -timeout=35m .
```

They need `kubectl` and `helm` on `PATH`. Phase 18 covers the control plane: the
CRDs, the controller Deployment and its RBAC, rendering, cluster-policy merging
and garbage collection. Phase 19 covers a filtered workload: Pod Security
rejecting `NET_ADMIN` under `baseline`, sidecar ordering, real egress under
containerd, denial Events, live policy reload, the example Helm chart, webhook
injection, and the audit-to-block rollout. The controller image rebuilds on every
run; the agent image comes from `G0EFILTER_IMAGE`.

CI runs them from `.github/workflows/test.yaml` on relevant pull requests,
nightly, and manual runs. The workflow loads the agent image; the harness builds
the controller image from the checked-out source.

`internal/harness` contains stack lifecycle and assertions. `compose.test.yaml`
uses unique names and per-stack policy directories for concurrent stacks.

## How assertions work

A blocked-traffic assertion requires the request to fail and g0efilter to record
a matching decision after it began. A failed request alone could be an unrelated
resolver, container or network failure.

Some paths record no verdict by design. Plain DNS mode accepts direct-IP traffic
in the kernel without logging it. Use `AssertReachable` and `AssertUnreachable`
for those paths, and pair them with `AssertIPVerdict` where an nflog decision
exists.

Every compose stack exports decisions over OTLP/HTTP to the `notify-sink`
container, which no policy allow-lists. Its `testdata/notify-sink/otlp` CGI
script records each request, so phases can assert what the agent exported.

## Stack reuse

`harness.Shared` reuses interchangeable deployments and locks each stack to one
test at a time. Use `harness.StartStack` for tests that change stack-level state,
such as restarts, volume contents or container flags.

Each suite sets the policy it needs rather than inheriting the previous one's.

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `E2E_FILTER_MODE` | `https` | `https`, `dns` or `dns-strict` |
| `E2E_BUILD` | `auto` | `auto` builds missing images, `force` always rebuilds, `never` skips |
| `E2E_LOG_TAIL` | `20` | Failure log tail; `0` dumps everything |
| `E2E_TESTCONTAINERS_LOG` | `0` | `1` prints Testcontainers lifecycle logs |
| `E2E_K8S` | `0` | `true` runs the Kubernetes phases against a k3s container |
| `G0EFILTER_IMAGE` | `g0efilter:test` | Agent image under test, with inspection tools |
| `G0EFILTER_PRODUCTION_IMAGE` | `g0efilter:production` | The shipped image, for the image and grant request phases |
| `E2E_NOTIFY_SINK_IMAGE` | pinned `busybox:stable` | gotify, ntfy and OTLP sink |
| `E2E_MAX_MEMORY_MIB` | `256` | Memory ceiling |
| `E2E_MAX_MEMORY_GROWTH_MIB` | `64` | Memory growth allowance |
| `LOAD_TOTAL` | `500` | Blocked requests in the load phase |
| `LOAD_TOTAL_HTTP` | `LOAD_TOTAL / 2` | Blocked HTTP requests |
| `LOAD_CONCURRENCY` | `50` | Load concurrency |
| `LOAD_ALLOWED` | `25` | Allowed requests in the mixed-load check |
| `LOAD_MAX_TIME` | `8` | Per-request timeout in seconds |
| `LOAD_MAX_LATENCY_MS` | `2000` | Median blocked-latency ceiling |
| `LOAD_MIN_ALLOWED_PERCENT` | `100` | Minimum successful allowed requests during mixed load |
| `LOAD_RECOVERY_PAUSE` | `4s` | Pause for DNS rate-limit recovery before mixed load |
| `LOAD_ALLOWED_URLS` | `https://probe.g0lab.com https://1.1.1.1` | Round-robin allowed URLs |
| `LOAD_BLOCKED_URL` | `https://denied.g0lab.com` | URL used for blocked HTTPS traffic |
| `LOAD_BLOCKED_URL_HTTP` | `http://denied.g0lab.com` | URL used for blocked HTTP traffic |
| `E2E_LOAD_MAX_MEMORY_MIB` | `384` | Memory ceiling after the load phase |
