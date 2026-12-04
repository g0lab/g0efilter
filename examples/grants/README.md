# Egress grant requests

This example runs the [approval service](../../docs/grants.md), a workload's
relay, g0efilter in `dns-strict` mode and a test workload with Docker Compose.
Requests are approved from the command line through the approval service's
admin socket.

## Set up keys once

```sh
cd examples/grants
docker compose run --rm setup keygen -out /keys/signing.pem -pub /public/signing.pub
docker compose run --rm setup keygen -out /offline/token.pem -pub /keys/token.pub
docker compose run --rm setup token -key /offline/token.pem -issuer https://approver.grants.internal:8443 \
  -workload demo-agent -days 7 -out /relay/token
docker compose run --rm setup selfsigned -host approver.grants.internal -cert /public/tls.pem -key /keys/tls.key
```

- `signing.pem` signs grant sets; the relay trusts `signing.pub`.
- `token.pem` signs workload tokens. Only the setup service mounts it; the
  approval service has its public half.
- The self-signed certificate is for this example. Use your own certificate
  authority elsewhere.

Every g0efilter service runs the one image: the approval service, relay and
setup with `/app/g0efilter-grants` as the entrypoint and no capabilities. It needs
a release with [grants file](../../docs/policy.md#grants-file) support. To build
it from this repository instead:

```sh
docker build -f agent/Containerfile --build-arg BINARY=source -t g0efilter:local ../..
export G0EFILTER_IMAGE=g0efilter:local
```

## Ask, approve, connect

```sh
docker compose up -d
docker compose exec agent curl -sS --max-time 5 https://example.com   # blocked
```

The relay's container holds the CLI and shares the workload's network, so ask
from there as an agent would:

```sh
docker compose exec relay /app/g0efilter-grants request \
  -minutes 5 -reason 'fetch the example page' example.com
```

It waits for a decision. In another terminal, list and approve the request:

```sh
docker compose exec approver /app/g0efilter-grants admin list
docker compose exec approver /app/g0efilter-grants admin approve -minutes 5 REQUEST_ID
```

The `request` command exits 0 once g0efilter has applied the grant:

```sh
docker compose exec agent curl -sS -o /dev/null -w '%{http_code}\n' https://example.com
docker compose logs g0efilter | grep policy.grant_added
```

Revoke it early with `admin revoke GRANT_ID`, or let it lapse.

## Connect an agent

Copy `/app/g0efilter-grants` into the agent's image and register its MCP server
(see [connecting agents](../../docs/grants.md#connecting-agents)). The agent
must share g0efilter's network namespace, as `agent` does here.

## Clean up

```sh
docker compose down -v
```
