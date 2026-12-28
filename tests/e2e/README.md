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
| every mode | shared phases, learning, resources, load, notifications, resilience, clean shutdown, production image, DNS over TCP, metrics, throughput |
| `https` | adds IPv6, audit, images, ignored alerts, IP port constraints, proxy port guards, HTTPS evasion |
| `dns` | adds IP allowlist, proxy port guards |
| `dns-strict` | adds dns-strict enforcement, IP allowlist, ignored alerts, IP/domain port constraints, grant requests, answer integrity |

The suite builds `g0efilter:test` and `g0efilter:production` from the repository
source when they are missing, so a fresh clone needs no separate step. It will not
rebuild an existing image, so rebuild explicitly after changing agent code:

```sh
cd tests/e2e
E2E_BUILD=force go test -count=1 -v -p 1 -parallel=1 -timeout=35m ./...
```

CI compiles the suite and its DNS fixture once (`.github/scripts/e2e-tools.sh`; the
harness takes a built fixture from `E2E_DNSFIXTURE`) and runs each mode as two
jobs, `load` and `rest`. `.github/scripts/e2e-shard.sh` names the tests in `load`, the
longest ones, and `rest` runs every other test, so a new test needs no change there.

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

Last, it checks that a resolved address closes once its TTL lapses, which waits
about a minute: the fixture answers with a 60-second TTL, the agent's floor.

## Proxy edges

- Phase 21 sends malformed TLS, HTTP and DNS, and checks the agent parsed and refused
  each one its mode proxies before asserting it survived. It also writes policies the agent must refuse whole, one that does not
  parse and one with a bad entry beside an allowed one, and asserts the previous
  policy stays in force and the reload failures are counted.
- Phase 27 sends traffic straight to the active proxies' ports from another host,
  against a control listener in the agent's namespace; phase 25 covers dns-strict.
  In `https`, it also reaches a service on the workload's loopback without the
  proxies, and adds a NAT rule of its own that sends loopback traffic to an
  unlisted address, which the filter must block.
- Phase 28, in `https`, pipelines a request for a denied host behind an allowed
  one on one connection, expecting only the allowed one's answer, and sends HTTP/3
  (UDP 443) to an allowed name's address.
- Phase 29 resolves over TCP through the proxy, or in `https` past it to the IP
  allowlist.
- Phase 30 scrapes the Prometheus endpoint every stack serves on loopback
  (`METRICS_ADDR` in `compose.test.yaml`) and checks its metric names and labels.

## Throughput

Phase 31 runs the candidate's production image beside the last release
(`ReleaseImage` in `internal/harness/config.go`, which Renovate moves to each
release), each with a bulk server on its own network that the policy allows by
name. It measures bulk HTTPS and HTTP downloads and new HTTPS connections a
second in rounds, each round running every image back to back. Each round's
candidate result is divided by the release's from the same round, and the phase
fails when the median of those ratios falls under `E2E_MIN_THROUGHPUT_RATIO`.
Pairing within a round cancels out the host's speed and its drift between rounds,
and the median ignores one disturbed round; the floor leaves room for the noise
left, which reached about 25% on a shared 4 vCPU VM. In `https` mode it also logs
how the proxies compare with the kernel's direct path, an IP-allowlisted port on
the same server. It needs no internet beyond pulling the release images.

It then loads each image alike: 2,000 new HTTPS connections at a concurrency of 64
while two bulk downloads run. From each stressed round it pairs the rates, the
agent's CPU time per connection (`E2E_MAX_CPU_RATIO`) and the peak of its own
memory (`E2E_MAX_MEMORY_RATIO` of the release's, plus 8 MiB) with the release's,
all from that same round, and checks each median. The kernel's socket buffers are
logged but left out of that comparison: they follow each round's throughput,
swinging by tens of MiB for either image, and the rate checks and the shipped limit
below hold them. Docker's stats API reads CPU and memory from the host side, so
they work for the distroless release image. Both agents run under the memory limit
the sidecar ships with, as in a pod, and the candidate must come through the load
without being killed for memory or restarting. Phases 11 and 12 use that limit as
their ceiling too. Every round's values and ratios are logged.

- A miss is measured once more, for the candidate and the image it missed against,
  and fails only if that misses too. The second measurement runs on new containers:
  one pair can differ by half in CPU time for a whole run with the same code in both,
  so measuring that pair again would only confirm its noise. Both measurements are
  logged. Surviving the load is never measured again.
- With `E2E_ANCHOR=true`, which only the weekly CI run sets, it also holds the
  candidate to a fixed earlier release (`AnchorImage`), with looser limits
  (the `anchor` constants in `throughput_test.go`), so regressions too small to
  fail one release cannot stack up unseen. Only a person moves `AnchorImage`, when
  accepting a slower release.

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
injection, and the audit-to-block rollout. Last, it checks the fail-closed path:
a sidecar given a policy it refuses exits and its app never starts, and a
workload stays filtered while no agent serves, its process frozen from the node:
it cannot reach an in-cluster peer that an unfiltered pod reaches just before and
after each attempt. The controller image rebuilds on every run; the agent image comes from
`G0EFILTER_IMAGE`.

CI runs them from `.github/workflows/test.yaml` on relevant pull requests,
weekly, and on manual runs. The workflow loads the agent image; the harness builds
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
| `E2E_TESTER_IMAGE` | `TesterImage` in `internal/harness/config.go` | Workload in every stack and cluster pod |
| `E2E_NOTIFY_SINK_IMAGE` | pinned `busybox:stable` | gotify, ntfy and OTLP sink |
| `E2E_MIN_THROUGHPUT_RATIO` | `0.7` | Lowest share of the last release's throughput the candidate may reach |
| `E2E_MAX_CPU_RATIO` | `1.3` | Highest share of the last release's CPU per connection under load |
| `E2E_MAX_MEMORY_RATIO` | `1.2` | Highest share of the last release's own peak memory under load (socket buffers aside), plus 8 MiB |
| `E2E_ANCHOR` | `false` | `true` also holds the candidate to `AnchorImage`, a fixed earlier release |
| `E2E_MAX_MEMORY_MIB` | the sidecar's shipped limit (`resources.limits.memory` in `deploy/helm/g0efilter/values.yaml`) | Memory ceiling |
| `E2E_MAX_MEMORY_GROWTH_MIB` | half the shipped limit | Memory growth allowance |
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
| `E2E_LOAD_MAX_MEMORY_MIB` | the shipped limit | Memory ceiling after the load phase |
