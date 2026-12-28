# GitHub Actions

The Action filters traffic from a GitHub-hosted Ubuntu runner and adds blocked
or audited connections to the job summary. Add it before the steps you want to
protect.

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

This repository filters its own workflows; see
[`description.yaml`](https://github.com/g0lab/g0efilter/blob/main/.github/workflows/description.yaml)
for a working example.

## Inputs

| Input | Description | Default |
| --- | --- | --- |
| `allowed-domains` | Newline-separated domains | empty |
| `allowed-ips` | Newline-separated IPs or CIDRs | empty |
| `egress-policy` | `block` or `audit` | `block` |
| `mode` | `https`, `dns`, or `dns-strict` | `https` |
| `log-level` | g0efilter log level | `INFO` |
| `image` | Container image, or one pinned by digest | The release of the Action's own checkout |
| `lockdown-runner` | Disable later sudo and Docker access | `false` |
| `restore-direct-dns` | Undo [GitHub's egress proxy trial](https://github.com/actions/runner-images/issues/15583) on a hosted runner that is in it | `true` |
| `identity` | Names this runner in alerts and logs | `<owner>/<repo>/<workflow>` |
| `notification-urls` | Whitespace-separated shoutrrr URLs to alert on | empty |
| `notification-ignore` | Newline-separated rules for blocks that should not alert or clutter the report, added to the default group | empty |
| `notification-ignore-default` | Mute the default group, `default` (local addresses and NTP) | `true` |

The Action always permits GitHub's
[runner communication domains](https://docs.github.com/actions/reference/runners/self-hosted-runners)
the runner's DNS resolvers, and the Azure platform addresses a hosted runner needs.
In `https` and `dns-strict` each address is open only on the ports it serves: the
resolvers on 53, `168.63.129.16` on 53, 67, 80 and 32526, and `169.254.169.254` on
80, as [Microsoft lists them](https://learn.microsoft.com/azure/virtual-desktop/azurecommunicationips).
Plain `dns` mode cannot enforce a port, so it opens the whole address. Add any
package or container registries that the job needs.

In `dns` and `dns-strict`, setup fails unless the runner names a
resolver outside loopback (systemd-resolved's upstream file first, else
`/etc/resolv.conf`): the proxy forwards to it, and a loopback stub's own lookups
would come back through the filter.

Some GitHub-hosted runners are in a
[trial of GitHub's own egress proxy](https://github.com/actions/runner-images/issues/15583):
their resolver answers `api.github.com` with `127.0.0.2`, where a proxy dials onward,
and behind the filter those connections end before TLS starts. On such a runner, whatever
the `egress-policy`, setup (`action/direct-dns.sh`):

- removes the trial's `90-egress-proxy.conf` from systemd-resolved and restarts it;
- stops `egress-dns-resolver.service` and `egress-outbound-proxy.service`;
- points `/etc/resolv.conf` back at systemd-resolved.

It says so in its log, and warns if it could not. Set `restore-direct-dns: false` to
leave the runner alone and only be warned. This goes away once the trial does, or once
g0efilter works behind it.

> [!NOTE]
> Only GitHub-hosted Ubuntu runners are supported. Later containers are filtered
> when they use host networking, Docker's default bridge, or a `br-*`
> user-defined bridge. Traffic between containers is left to Docker's own
> isolation rules.
> Jobs that use `container:` are not supported because the Action is initialized
> inside that job container rather than on the runner host.

## Job report

The Action logs its allowlist in a collapsed `g0efilter allowlist` group. A `+`
marks workflow entries rather than the always-permitted baseline.

The post step then writes an egress report to the job summary:

- the mode, egress policy, and image that ran, with the digest of the image the
  container started from;
- every warning or error the filter logged that is not a traffic decision, such as
  a destination its proxy could not reach (`https.dst_conn_dial_error`) or one that
  closed the connection without answering (`https.dst_conn_no_response`), with a
  count and the latest line;
- a count of allowed, blocked, and audited decisions, by unique host;
- every blocked host with its component and destination, with the blocks matching
  `notification-ignore` collapsed into their own group;
- every audited host, which is reported but not blocked;
- every allowed host that was reached, collapsed;
- the full allowlist, split into workflow entries and the baseline.

The report is written even when nothing was blocked. The counts come from the filter's
log, and include the blocks folded away by `notification-ignore`. They leave out:

- connections straight to an allowed IP, which are logged only at `log-level: DEBUG`;
- allowed decisions at `WARN`, and every decision at `ERROR`;
- anything past the first 64 MiB of log.

The report and the job log say when either of the last two applies.

The post step also prints those warnings and errors to the job log, in a collapsed
`g0efilter logged ...` group, and a line counting the blocked, audited and allowed
decisions, so a failed step's log shows whether the filter was involved without opening
the summary.

The default image is the release of the Action's own checkout, so a commit pin is
as exact as a tag, and `@v0` or `@main` follow the newest release. To follow the
newest image whatever the pin, set `image: docker.io/g0lab/g0efilter:latest`. A
release image that cannot be pulled fails the step, so a pin never runs a different
release. `@main` can briefly name a release whose image is not published yet: pin a
release instead, or set `image`.

`:latest` moves to each new release, so one workflow can run a different filter
from one run to the next. The step warns whenever the image it runs follows
`:latest`; pin a digest (`docker.io/g0lab/g0efilter:vX.Y.Z@sha256:...`) where a run
must be reproducible. Whatever the pin or image, the step's log names the version
the running filter reports and the digest of the image it started from:

```text
Running g0efilter vX.Y.Z (commit 1a2b3c4) from docker.io/g0lab/g0efilter:vX.Y.Z (g0lab/g0efilter@sha256:...)
```

The step finishes once the filter's healthcheck passes: the policy is applied and
every proxy accepts connections, at any `log-level`. An image older than v0.7.0
has no healthcheck, so the step waits for its startup log line instead, which
needs `log-level` `INFO` or lower.

## Security limits

Filtering cannot stop data leaving through allowed destinations, including
GitHub services, logs, artifacts, caches, releases, and the API.

Keep custom allow rules small and use restrictive job
[`permissions:`](https://docs.github.com/actions/tutorials/authenticate-with-github_token#modifying-the-permissions-for-the-github_token).
Network filtering does not limit what the job token can do.

g0efilter reads TLS SNI and HTTP Host metadata but does not decrypt TLS, inject
a certificate authority, wrap container runtimes, or inspect encrypted paths
and request bodies.

## Notifications

Use `notification-urls` to alert on blocked egress while the job runs. It accepts
one or more [shoutrrr](https://shoutrrr.nickfedor.com/) URLs for the
[supported services](configuration.md#notifications).

```yaml
- uses: g0lab/g0efilter@v0
  with:
    allowed-domains: api.github.com
    notification-urls: ${{ secrets.NOTIFICATION_URLS }}
```

Keep the URLs in repository or organization secrets: they carry tokens. Each URL
is masked in the log and passed to the container through the environment, not the
command line where any process on the runner could read it.

The services need no `allowed-domains` entry: g0efilter's own traffic skips its
rules. In `dns` and `dns-strict` it resolves their hosts through the same
resolvers the proxy forwards to, rather than a stub such as systemd-resolved,
whose forwards meet the policy.

Alerts are titled with `identity`, which defaults to `<owner>/<repo>/<workflow>`.
Set it when several workflows notify the same channel.

The default group, `default`, mutes multicast, loopback, link-local, private-range
and unspecified addresses (`local`), and the runner's clock sync (`ntp`: UDP to port
123, which a GitHub-hosted runner retries all job long). `notification-ignore` adds to it, so a noisy domain is
one line. The same rules control which entries the job summary folds away, even
when notifications are off. Muting never changes enforcement: the connection is
still blocked and logged.

```yaml
    notification-ignore: |
      *.telemetry.example.com
      port:3478
      ip-only
```

Set `notification-ignore-default: false` to alert on local traffic and NTP too.

To share one list across workflows, keep it in an organization or repository
Actions variable and pass it in. GitHub resolves the variable before the job
starts, so no checkout is needed:

```yaml
    notification-ignore: |
      ${{ vars.G0EFILTER_IGNORE }}
      extra.example.com
```

See [configuration](configuration.md#notifications) for the full rule syntax.

## Lockdown mode

A later step can normally remove the filter through passwordless `sudo` or the
Docker socket, or rewrite the policy it rereads. Set `lockdown-runner: true` to
disable both and hand the policy to root after the filter starts, so it holds for
the rest of the job.

```yaml
- uses: g0lab/g0efilter@v0
  with:
    allowed-domains: api.github.com
    lockdown-runner: true
```

> [!WARNING]
> Use lockdown only on GitHub-hosted runners. Later steps cannot use `sudo`,
> Docker commands, or Docker-based actions. The final report may be empty
> because the post step cannot read container logs.
