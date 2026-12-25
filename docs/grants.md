# Egress grant requests

An agent behind g0efilter can ask for a host it is not allowed to reach. A person
approves it for a few minutes, and g0efilter enforces the grant until it lapses.
The agent can only ask: it cannot approve, widen or extend a grant itself.

Grants need g0efilter in [`dns-strict`](modes.md#dns-strict-mode) mode with a
default-deny policy. A grant is one protocol, host and port, such as
`tcp/api.example.com:443`, exactly as the approver sees it; other modes cannot
enforce a port, so g0efilter rejects such grants there.

```
 workload (pod, VM or CI job)                    anywhere

 agent
   |
   |  request_egress (MCP, CLI or HTTP)
   v
 relay  ----- request + workload identity ---->  approval service
        <-------- signed grant set ------------  checks identity and limits,
   |               (both over TLS)               notifies, a person approves
   |
   |  verifies the set, writes the grants file
   v
 g0efilter
    enforces the policy plus the grants file
```

- **g0efilter** enforces the policy plus a [grants file](policy.md#grants-file).
  Grants lapse inside the agent, so nothing else has to be up for them to end.
- **The relay** runs beside one workload. It answers the workload's requests on
  loopback, presents the workload's identity to the approval service, verifies
  each signed grant set and writes the grants file. It holds no capability.
- **The approval service** checks who is asking and what they may ask for,
  notifies approvers and signs each workload's grants in force.
- **The request tools** are an MCP server and a CLI, both thin clients of the
  relay's local API.

All four are subcommands of `g0efilter-grants`, which ships beside the agent in
the g0efilter image as `/app/g0efilter-grants`. Run it as the container's
entrypoint, with no capabilities: unlike `/app/g0efilter` it holds no file
capability, so it starts without `NET_ADMIN`. The image's healthcheck runs the
agent, so give these containers their own:

- Compose: `entrypoint: ['/app/g0efilter-grants']`, `command: ['relay']` and a
  healthcheck such as `['CMD', '/app/g0efilter-grants', 'healthcheck',
  '127.0.0.1:65200']`.
- Kubernetes: `command: ['/app/g0efilter-grants']` and `args: ['relay']`.

The APIs are specified in [api/](../grants/api/).

## Quick start

[examples/grants](../examples/grants/) runs the approval service, a relay, the
agent and a workload with Docker Compose, approving from the command line.

## Approval service

```sh
g0efilter-grants approver -config /etc/g0efilter-grants/approver.yaml
```

```yaml
publicUrl: https://grants.example.com   # where relays and approvers reach it
listen: ':8443'
tls: {certFile: /etc/tls/tls.crt, keyFile: /etc/tls/tls.key}  # or terminate TLS in front
signingKeyFile: /etc/g0efilter-grants/signing.pem
stateFile: /var/lib/g0efilter-grants/state.json
adminSocket: /run/g0efilter-grants/admin.sock  # optional local approvals
oidc:                                           # optional web approvals
  issuer: https://login.example.com
  clientId: g0efilter-grants
  clientSecretFile: /etc/g0efilter-grants/oidc-secret
  groupsClaim: groups
issuers:
  - name: cluster
    issuer: https://kubernetes.default.svc.cluster.local
    audience: g0efilter-grants
defaults:
  maxMinutes: 15          # the longest grant
  choices: [1, 5, 15]     # lengths offered to approvers
  ports: ['tcp/443']      # what a workload may ask for
  requestLifetime: 15m    # how long a request waits for a decision
  maxPending: 5
  maxPerHour: 30
never: [pastebin.com]     # hosts, and their subdomains, never granted
approvers: ['group:egress-admins']
workloads:
  - name: payments-agent
    issuer: cluster
    subject: system:serviceaccount:payments:agent
    approvers: ['email:alice@example.com']
    maxMinutes: 5
notify:
  urlsFile: /etc/g0efilter-grants/notify-urls
  webhooks:
    - url: https://hooks.example.com/g0efilter
      secretFile: /etc/g0efilter-grants/webhook-secret
```

- Unknown keys are rejected. Secrets are always files, never values in the config.
- Make the signing key with `g0efilter-grants keygen -out signing.pem`; relays
  trust `signing.pem.pub`.
- Without `stateFile`, requests and grants are lost on restart. The state is one
  file written atomically, so run one replica.
- Without `tls`, serve it behind a TLS proxy: relays refuse plain HTTP except on
  loopback, and sign-in needs an `https` `publicUrl`. With it, a renewed certificate
  is served within a minute, with no restart.
- `maxMinutes`, `maxPending` and `maxPerHour` must be at least 1, a workload's own
  `maxMinutes` included. Leave one out for its default.
- Signing out ends the session with this service only, not with the identity provider.

### Workload identity

A workload names itself in each request; the service accepts it only with a
token from the workload's `issuer` whose `sub` is the workload's `subject`, and
whose `claims`, if listed, match exactly. Tokens are OpenID Connect JWTs, checked
for signature, issuer, audience and expiry.

- **Kubernetes:** a projected service account token for the relay container
  alone, with the issuer's `audience`. For the cluster's own issuer from inside
  the cluster, add `caFile` and `bearerTokenFile` (the service account's CA and
  token), and `jwksUrl: https://kubernetes.default.svc/openid/v1/jwks`: the
  bearer token is sent only to the `issuer` and `jwksUrl` origins, never to a
  key URL a discovery document names, and never across a redirect. Kubernetes
  grants issuer discovery to service accounts by default; otherwise bind the
  `system:service-account-issuer-discovery` ClusterRole.
- Tokens are checked offline, so a pod's token stays valid until it expires,
  even after the pod is deleted. Keep the projected token's lifetime short.
- **GitHub Actions:** issuer `https://token.actions.githubusercontent.com`, a
  `subject` such as `repo:org/repo:ref:refs/heads/main`, and `claims` such as
  `repository_owner`. Request the token with the issuer's audience and keep the
  relay's token file fresh: GitHub tokens last minutes.
- **Anything else (Docker, a VM):** tokens the service verifies itself. Make a
  key offline, give the service its public half, and issue each relay a token:

  ```sh
  g0efilter-grants keygen -out token.pem           # keep token.pem offline
  g0efilter-grants token -key token.pem -issuer https://grants.example.com \
    -workload payments-agent -days 30 > relay-token
  ```

  ```yaml
  tokenPublicKeyFile: /etc/g0efilter-grants/token.pem.pub
  workloads:
    - {name: payments-agent, issuer: self, subject: payments-agent}
  ```

  These tokens cannot be revoked one at a time: keep them short and rotate the
  key to revoke them all.

### Approving

- **Web:** with `oidc`, approvers sign in with your identity provider
  (authorization code flow with PKCE). Each sees only the workloads whose
  `approvers` name them, by `email:`, `group:` or `sub:`. A request page shows
  the exact destination, the workload's reason as untrusted text, and the
  lengths offered.
- `email:` matches only when the ID token's `email_verified` claim is `true`.
  Some providers, Entra ID among them, send an unverified `email` and no such
  claim: name those approvers by `sub:` or `group:`.
- **Local:** with `adminSocket`, anyone who can open the socket file approves.
  Keep its directory private to the operator; never mount it into a workload.

  ```sh
  g0efilter-grants admin list
  g0efilter-grants admin approve -minutes 5 REQUEST_ID
  g0efilter-grants admin deny -message 'use the mirror' REQUEST_ID
  g0efilter-grants admin revoke GRANT_ID
  ```

### Notifications

- `urlsFile` holds [shoutrrr URLs](configuration.md#notifications) (Slack,
  Teams, Telegram, ntfy, email and more). A new request sends a message with the
  workload, the destination and how to decide: a review link with `oidc`, an
  `admin list` hint with `adminSocket`. The link approves nothing on its own.
- Chat messages leave out the workload's reason, whose markup or bare links a
  chat app could render as a convincing link. Read it on the review page, in
  `admin list` or in the webhook event, and escape it wherever you show it.
- Each webhook receives every event as a
  [CloudEvent](https://cloudevents.io/) in structured JSON, signed per
  [Standard Webhooks](https://www.standardwebhooks.com/): verify
  `Webhook-Signature` as `v1,` and the base64 HMAC-SHA256 of
  `Webhook-Id.Webhook-Timestamp.body` with the secret, and refuse old timestamps.
  The secret is raw bytes or `whsec_` and base64, at least 24 bytes. Deliveries
  retry on timeouts, 408, 429 and 5xx.

| Event type | When |
| --- | --- |
| `com.g0lab.g0efilter.grants.request.created` | A workload asked |
| `com.g0lab.g0efilter.grants.request.approved` | An approver allowed it |
| `com.g0lab.g0efilter.grants.request.denied` | An approver refused it |
| `com.g0lab.g0efilter.grants.request.expired` | Nobody answered in `requestLifetime` |
| `com.g0lab.g0efilter.grants.grant.revoked` | An approver withdrew a grant early |

The service also logs each of these as a JSON line (`grants.request_created`
and so on) naming the workload, destination, minutes and approver.

## Relay

Run it beside the agent, sharing the workload's network namespace (a pod's
containers, or `network_mode: service:g0efilter` in Compose). It shares two
directories with g0efilter and nothing else: the grants file's, which it writes
and g0efilter reads, and the one holding g0efilter's
[`HEALTH_SOCKET_PATH`](configuration.md), which g0efilter writes and it reads.

| Variable | Description | Default |
| --- | --- | --- |
| `RELAY_APPROVER_URL` | The approval service's `publicUrl` | required |
| `RELAY_CA_FILE` | Extra CA certificates for it | unset |
| `RELAY_WORKLOAD` | This workload's name | required |
| `RELAY_TOKEN_FILE` | Its identity token, re-read on every call | required |
| `RELAY_PUBLIC_KEY_FILE` | The service's grant-set public keys | required |
| `GRANTS_PATH` | The grants file g0efilter reads | required |
| `RELAY_LISTEN` | Loopback address or `unix:/path` for requests | `127.0.0.1:65200` |
| `RELAY_FILTER_HEALTH` | g0efilter's `HEALTH_SOCKET_PATH`, which confirms a grants file applied | `/run/g0efilter/health.sock` |
| `RELAY_MAX_MINUTES` | The longest grant it accepts, a whole number; the relay refuses to start on anything else | `60` |

- It accepts a grant set only when it is signed by a listed key, typed as a grant
  set, issued by `RELAY_APPROVER_URL` for this workload, fresh, and echoes the
  random nonce the relay sent with that fetch. It refuses any grant the agent
  would refuse, already lapsed, or longer than its cap.
- `inForce` is true only while g0efilter's health socket file reports the grants
  file the relay wrote as applied: its rules are installed for new lookups. A
  workload's cached DNS answer from before the grant can still fail until it
  looks the name up again.
- The relay never trusts g0efilter's abstract health socket, which anything in
  the network namespace can reach or claim first.
- Add the approval service to the policy, by a name with a dot: the relay's own
  traffic is filtered.
- Its local API needs no credential: anything in the workload can ask, and
  asking grants nothing.

## Without the approval service

Anything trusted to grant can write the [grants file](policy.md#grants-file)
itself: a host-side approval tool, a chat bot, a script an operator runs. The
filter enforces the same limits whatever wrote it, and `g0efilter status` in the
agent's container reports the `grantsHash` it applied. The relay and approval
service add workload requests, approver sign-in and signed, revocable grants on
top.

## Connecting agents

Copy `g0efilter-grants` into the agent's image, for example
`COPY --from=docker.io/g0lab/g0efilter:v0 /app/g0efilter-grants /usr/local/bin/`.

**MCP**, for Claude Code, Codex and any MCP client: `g0efilter-grants mcp` serves
`request_egress`, `egress_request_status` and `list_egress_grants` on stdio. A
request waits for the decision (`RELAY_WAIT`, a duration such as `90s`, two minutes by default) and
returns whether the grant is in force and when it lapses.

```json
{"mcpServers": {"egress": {"command": "g0efilter-grants", "args": ["mcp"]}}}
```

```toml
# Codex: ~/.codex/config.toml
[mcp_servers.egress]
command = "g0efilter-grants"
args = ["mcp"]
```

**CLI:** `g0efilter-grants request -reason 'fetch the release notes' api.example.com`
waits and exits 0 once the grant is in force, 3 if refused, 4 if still pending.

**HTTP:** `POST http://127.0.0.1:65200/v1/requests`, then
`GET /v1/requests/{id}?wait=60`; see [relay.openapi.yaml](../grants/api/relay.openapi.yaml).

Hosted agents that run in their vendor's sandbox, such as Claude Code on the web
or Codex cloud, sit outside your network; g0efilter cannot filter or grant them.

## Security model

- **Enforcement is out of the agent's reach.** g0efilter holds the only network
  capability; the agent cannot write the grants file, which only the relay and
  g0efilter mount.
- **Asking is all the agent can do.** The workload's identity comes from the
  relay's token, never the request, so it cannot ask as another workload, and a
  grant reaches only its own g0efilter.
- **Approving needs a person.** On the web that is an OIDC sign-in by a listed
  approver, a session cookie that is `Secure`, `HttpOnly` and `__Host-`
  prefixed, a per-session form token and cross-origin refusal. Locally it is
  access to the admin socket file. Neither is reachable from the workload.
- **Confirmation is out of the agent's reach too.** The relay learns a grant is
  in force from a socket file in a directory the workload does not mount, so the
  workload cannot fake it.
- **Grants are narrow and short.** One exact ASCII host, a port the workload may
  ask for, at most `maxMinutes` and the relay's cap. Wildcards, IP addresses and
  internationalised names are refused at every step.
- **Every decision is signed and saved.** Relays verify Ed25519 grant sets with
  pinned keys and a per-fetch nonce, so a forged or replayed answer adds
  nothing. The service reports a decision only once its state file holds it,
  and signs only grants its current config still permits.
- **Untrusted text stays text.** A reason is cut to one line of 500 characters
  with control, bidirectional, zero-width and variation-selector characters
  removed, and shown escaped.
- **It fails closed.** If the relay or the service stops, nothing new is
  granted and grants still lapse on time. A lapse stops new connections; one
  already open continues ([grants](policy.md#grants)). A revocation reaches a relay on its
  next sync, at once when the relay is connected. A grant set lasts five
  minutes, since a relay that cannot reach the service could be missing a
  revocation: the relay writes its expiry into the grants file as `validUntil`,
  and g0efilter itself drops the grants once that passes, within five minutes of
  the last sync, even if the relay has crashed or cannot write.
- **"In force" means enforced.** The relay reports a grant in force only while
  g0efilter is ready, its DNS proxy is listening and it reports the file the
  relay wrote, rechecked every 10 seconds. The approval pages cannot know that, so
  they list what is approved, not what is in force.
- **Revocation and expiry stop new connections.** A connection opened while a
  grant was in force continues until it closes.

Limits:

- In `dns-strict`, a grant opens the addresses the host resolves to. On a CDN,
  other sites served from them are reachable by address until it lapses.
- An allowed host can still carry data out; filtering limits where data goes,
  not what an allowed credential can do.
- A workload can word its reason to persuade. Keep grants short, offer short
  lengths and use `never` for hosts that should never be granted.
- On Kubernetes, neither the chart nor the controller injects the relay yet:
  add it to the pod by hand, with two `emptyDir` volumes shared by the relay and
  g0efilter: one for the grants file, one for `HEALTH_SOCKET_PATH`. Where
  filtering must be mandatory, turn on
  [mandatory filtering](kubernetes.md#mandatory-filtering): otherwise pod
  authors can opt out of the webhook.

## Operations

- **Rotate the signing key:** make a new one, add its `.pub` to every relay's
  `RELAY_PUBLIC_KEY_FILE` beside the current key, point `signingKeyFile` at it,
  then remove the old key from relays.
- **Logs to look for:** `relay.grants_unconfirmed` (g0efilter did not apply the
  file: check it runs `dns-strict` with a default-deny policy, its `GRANTS_PATH`
  and its `policy.grants_rejected`),
  `relay.sync_failed` (the service is unreachable, or the token or CA is wrong),
  `grants.auth_failed` (a token did not match its workload),
  `grants.request_refused` (a workload asked for something its limits do not allow),
  `grants.tls_reload_failed` (a renewed certificate could not be read, so the last
  good one is still served),
  `grants.state_uncertain` (the service saved a change but could not sync its
  state directory, so it stopped; after the restart, check whether the last
  decision was kept).
