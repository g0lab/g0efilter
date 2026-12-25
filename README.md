[![agent pulls](https://img.shields.io/docker/pulls/g0lab/g0efilter.svg?label=agent%20pulls)](https://hub.docker.com/r/g0lab/g0efilter)
[![controller pulls](https://img.shields.io/docker/pulls/g0lab/g0efilter-controller.svg?label=controller%20pulls)](https://hub.docker.com/r/g0lab/g0efilter-controller)
[![CI (Go)](https://github.com/g0lab/g0efilter/actions/workflows/ci-go.yaml/badge.svg)](https://github.com/g0lab/g0efilter/actions/workflows/ci-go.yaml)
[![Tests](https://github.com/g0lab/g0efilter/actions/workflows/test.yaml/badge.svg)](https://github.com/g0lab/g0efilter/actions/workflows/test.yaml)
[![codecov](https://codecov.io/gh/g0lab/g0efilter/graph/badge.svg?token=owO27TfE79)](https://codecov.io/gh/g0lab/g0efilter)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/g0lab/g0efilter/badge)](https://scorecard.dev/viewer/?uri=github.com/g0lab/g0efilter)

[![agent vulns](https://raw.githubusercontent.com/g0lab/g0efilter/image-scans/badges/g0efilter.svg)](https://github.com/g0lab/g0efilter/tree/image-scans)

[![controller vulns](https://raw.githubusercontent.com/g0lab/g0efilter/image-scans/badges/g0efilter-controller.svg)](https://github.com/g0lab/g0efilter/tree/image-scans)

> [!NOTE]
> Portions of this project were developed with the assistance of AI tools.

> [!WARNING]
> g0efilter is in active development. Its configuration is not stable yet.

g0efilter controls network traffic leaving your containers. It runs beside a
workload and applies IP and domain rules without decrypting TLS traffic.

## Features

- Allow or block traffic by IP, CIDR, or domain.
- Match exact domains, wildcards, or regular expressions.
- Choose HTTPS inspection, DNS filtering, or strict DNS filtering.
- Start with either a default-deny allowlist or a default-allow denylist.
- Test and build policies with audit and learning modes.
- Reload policies without restarting the container; allowlist changes apply
  without restarting the filter.
- Allow a host for a set time with [grants](docs/policy.md#grants) that lapse on
  their own, and let agents ask for them: an [approval service](docs/grants.md)
  notifies a person, who approves one host for a few minutes.
- Send alerts to chat, push, email or
  [webhook services](docs/configuration.md#notifications).
- Export filter decisions as
  [OpenTelemetry logs](docs/configuration.md#export-decisions-with-opentelemetry)
  and serve Prometheus metrics.
- Manage Kubernetes policies and inject sidecars with the optional controller.

## Quick start

Create a policy directory:

```sh
mkdir -p policy
```

Add `policy/policy.yaml`:

```yaml
allowlist:
  ips:
    - '1.1.1.1'
  domains:
    - 'github.com'
    - '*.alpinelinux.org'
```

Save this as `docker-compose.yaml`:

```yaml
services:
  g0efilter:
    image: docker.io/g0lab/g0efilter:v0
    volumes:
      - ./policy/:/app/policy/
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges
    read_only: true
    # Checked every second until healthy, which g0efilter reports once its
    # rules are in place.
    healthcheck:
      start_period: 30s
      start_interval: 1s

  example-container:
    image: docker.io/alpine/curl:latest
    command: sh -c "sleep infinity"
    network_mode: "service:g0efilter"
    # Must not run before the rules do.
    depends_on:
      g0efilter:
        condition: service_healthy
    # Shares g0efilter's network, so it must not keep NET_RAW or NET_ADMIN,
    # which could bypass the filter.
    cap_drop:
      - ALL
```

Start the services:

```sh
docker compose up -d
```

See the [examples](examples/) for complete Compose files and policies. See
[the privilege model](docs/configuration.md#privileges) for how the container
runs unprivileged with only `NET_ADMIN`. The agent image is built on distroless
`static` and programs nftables over netlink, so it has no shell or `nft` binary.

## Filter modes

Attached containers share g0efilter's network namespace. Allowed IPs and CIDRs
pass through directly. Other traffic is handled by `FILTER_MODE`.

| Mode | Checks domains at | Blocks hardcoded IPs? | Best for |
| --- | --- | ---: | --- |
| `https` | Connection time, using TLS SNI, or each HTTP request's host | Unless sent with an allowed name on 80 or 443 | Precise control of web traffic |
| `dns` | DNS lookup time | No | Simple, broad filtering |
| `dns-strict` | DNS lookup and connection time | Yes | Strict domain filtering on any port |

See [filter modes](docs/modes.md) for details and limits.

Use `dns-strict` when a workload connects to allowed domains over protocols or
ports other than HTTP and HTTPS. It allows IPs learned through approved DNS
lookups while blocking direct-IP and alternate-DNS bypasses.

> [!NOTE]
> Workloads must not listen on g0efilter's internal HTTP, HTTPS, or DNS ports.
> The defaults are 65080, 65443, and 65053.

## Policy

```yaml
allowlist:
  ips:
    - '1.1.1.1'
    - '192.168.0.0/16'
  domains:
    - 'github.com'
    - '*.alpinelinux.org'
    - '/cache-[0-9]+\.example\.com/'
```

Mount the policy directory, not only the file. This keeps live reload working
when an editor replaces the file during save.

Policies can also use a default-allow denylist, learning mode, or audit mode.
See [policy](docs/policy.md) for patterns and policy modes. See
[environment variables](docs/configuration.md#environment-variables) for
configuration.

## Kubernetes

g0efilter runs as a sidecar that filters the whole pod. Application containers
need no extra privileges. A Kustomize component can add the sidecar without
changing the workload manifests.

```yaml
components:
  - github.com/g0lab/g0efilter//deploy/kustomize/sidecar?ref=v0.11.5
```

The component patches Deployment, StatefulSet, DaemonSet, ReplicaSet, Job and CronJob.
There is also a Helm library chart for charts you maintain, a Helm post-renderer
for third-party charts you cannot edit, and a mutating webhook that injects the
sidecar at admission for pods you do not template at all.

To run it cluster-wide, install the control plane and label the namespaces to
filter:

```sh
helm install g0efilter oci://ghcr.io/g0lab/helm/g0efilter-controller \
  --namespace g0efilter-system --create-namespace
kubectl label namespace <namespace> g0efilter.g0lab.com/inject=enabled
```

Pods also need to match an `EgressPolicy`; the namespace label alone does not
trigger injection. See the [policy example](docs/kubernetes.md#writing-a-policy),
and start with `enforcement: audit` to see what it would deny. Pod authors can
opt out unless the namespace has
[mandatory filtering](docs/kubernetes.md#mandatory-filtering).

Admission waits for the controller to render the current policy. Where a
`ClusterEgressPolicy` selects the namespace it also waits for the rendered
baseline revision to match, so new selected pods are rejected until a baseline
change is reconciled. Running pods are never affected.

Certificate Secret access is namespace-scoped and omitted when cert-manager owns
the certificate. The controller chart can also restrict webhook ingress to explicit
API-server CIDRs; see [webhook network isolation](docs/kubernetes.md#webhook-network-isolation).

Two charts are published through a Helm repository at
`https://g0lab.github.io/g0efilter` and as OCI artifacts under
`oci://ghcr.io/g0lab/helm`:

| Chart | Type | Use |
| --- | --- | --- |
| `g0efilter-controller` | application | the control plane: controller, webhook and CRDs |
| `g0efilter` | library | sidecar templates for a chart you maintain |

Render-time integrations mount a policy ConfigMap directly. The webhook uses a
controller to render one from each `EgressPolicy`. Kubernetes Events and
Prometheus metrics are optional.

See [Kubernetes](docs/kubernetes.md) for all four integrations, the full
`EgressPolicy` sidecar options, policy distribution, and the required namespace
label.

## GitHub Actions

The GitHub Action filters traffic from the runner. Add it before the steps you
want to protect.

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Filter egress
        uses: g0lab/g0efilter@v0
        with:
          egress-policy: block
          allowed-domains: |
            *.npmjs.org
            nodejs.org

      - uses: actions/checkout@v7
```

The workflow logs its allowlist. The job summary lists blocked, audited and
allowed hosts.

See [GitHub Actions](docs/github-actions.md) for inputs, built-in allow rules,
the job report, and security limits.

## Documentation

- [Filter modes](docs/modes.md)
- [Policy](docs/policy.md)
- [Egress grant requests](docs/grants.md)
- [Kubernetes](docs/kubernetes.md)
- [Configuration and environment variables](docs/configuration.md)
- [GitHub Actions](docs/github-actions.md)
- [Upgrading](docs/upgrading.md)
- [Verifying releases](docs/verifying.md)
- [Contributing](CONTRIBUTING.md), including [how to release](CONTRIBUTING.md#releasing)

## Verify releases

Images, binaries and Helm charts carry keyless signatures and signed SLSA
provenance from the release workflow, and each image has an OpenVEX document for
vulnerability scanners. To check an image's provenance:

```sh
gh attestation verify oci://docker.io/g0lab/g0efilter:v0 \
  --repo g0lab/g0efilter \
  --signer-workflow g0lab/g0efilter/.github/workflows/release-build.yaml
```

See [Verifying releases](docs/verifying.md) for Cosign signatures, checksums,
SBOMs and VEX.

## License

MIT, see [LICENSE](LICENSE).
