# Policy

## Allowlist

The default policy blocks traffic unless an IP or domain matches the allowlist:

```yaml
allowlist:
  ips:
    - '1.1.1.1'
    - '192.168.0.0/16'
  domains:
    - 'github.com'                    # exact
    - '*.alpinelinux.org'             # wildcard
    - 'bucket.*.r2.example.com'       # mid-name wildcard
    - '/cache-[0-9]+\.example\.com/'  # regular expression
```

`*` matches one or more characters, including dots. Regular expressions are
case-insensitive and match the whole hostname. An entry made only of `*` labels,
such as `*` or `*.*`, is refused, as it would leave a default-deny policy open.
For an open policy set `default_action: allow`. To see everything a workload
reaches before writing its allowlist, run in audit or learning mode
([configuration](configuration.md)).

The policy is one YAML document: a file holding a second is refused, since its rules
would otherwise be ignored.

Write an IPv4 address or range in IPv4 form: an IPv4-mapped IPv6 entry such as
`::ffff:192.0.2.1` is refused. The IPv4 entry also covers that address's
IPv4-mapped form.

### Protocol and port constraints

An allowlist IP entry can be restricted to a protocol and port. A bare IP or
CIDR still allows every port.

```yaml
allowlist:
  ips:
    - '1.2.3.4'
    - '1.2.3.4:3389'            # tcp is implied
    - 'udp/1.2.3.4:53'
    - 'tcp/[2606:4700::1]:443'
    - '[192.168.0.0/16]:443'
    - 'udp/[2606:4700::/32]:53'
```

CIDR ranges use the same syntax. Brackets are required around an IPv6 address or
CIDR when a port follows and are optional for IPv4.

A protocol prefix must be `tcp` or `udp` and requires a port. Port constraints
are enforced by the default-deny packet filter (`https` and `dns-strict`).
They are rejected at startup in `dns` mode and permissive configurations
(`default_action: allow` or learning mode), where they cannot be enforced.

#### Domain entries (dns-strict only)

Allowlist domains use the same syntax for exact, wildcard and regex patterns:

```yaml
allowlist:
  domains:
    - 'github.com'
    - 'tcp/github.com:443'
    - 'udp/ntp.example.com:123'
    - '*.cdn.example.com:443'
```

The DNS proxy adds each answer to a protocol/port set that expires with the
record's TTL. This IP-layer enforcement is available only in default-deny
`dns-strict`; other modes and permissive configurations reject constrained
domains at startup.

Resolved-IP enforcement has two consequences:

- The kernel matches on address, not hostname. On shared hosting or a CDN,
  `tcp/example.com:443` opens tcp/443 to whatever address that name resolves to,
  including other sites served from it.
- An unconstrained domain or IP entry for the same address takes precedence.

The policy reloads when the file changes. Mount its directory because many
editors replace the file when saving:

```yaml
volumes:
  - ./policy/:/app/policy/
```

A change confined to allowlist domains and [grants](#grants) applies in place:
the proxies use the new list from the next lookup, connection or plain HTTP request
without restarting. An HTTPS connection already open keeps going, as does an HTTP
request already forwarded.
Any other change, such as an IP, the denylist, `default_action` or the `runtime`
block, rebuilds the ruleset and restarts the filter services, so a connection
landing in that brief window is refused rather than allowed through, and an open HTTP
connection takes no more requests. In `dns-strict`, removing or narrowing a domain also rebuilds, which clears the
addresses it had resolved. The new policy is validated first: if it is rejected,
the previous one keeps enforcing. A key g0efilter does not know, such as a misspelt
`denylist`, is ignored and logged as `policy.unknown_keys`, so check for it after
an edit.

The file is hashed every five seconds; unchanged content does not reload. Send
`SIGHUP` to apply a changed file immediately:

```sh
docker kill --signal HUP g0efilter
```

Environment variables can replace file-based lists. The file is then not the
enforced policy, so g0efilter stops watching it and reports
`policy.watcher_disabled`; a later `SIGHUP` reports `policy.reload_ignored`. See
[environment variables](configuration.md#environment-variables).

## Grants

A grant is a temporary allowlist entry that lapses at a set time, for a
destination approved for one task rather than for good:

```yaml
allowlist:
  domains:
    - 'github.com'
grants:
  - entry: 'tcp/api.example.com:443'
    expires: '2026-12-01T06:00:00Z'
```

- `entry` names one exact host, optionally with a protocol and port as above
  (`dns-strict` only). Wildcards, regular expressions, IP addresses and
  internationalised names are rejected, so a grant never covers more than the
  name approved.
- `expires` is an RFC 3339 time with a zone offset. A lapsed grant is ignored
  rather than rejected, so it can stay in the file until it is tidied up.
- Grants apply and lapse in place, without reloading the file. A lapse stops new
  lookups, connections and requests; a connection already open stays open, as on any
  reload. In `dns-strict`, addresses resolved under a grant expire with it.
- Each grant that takes effect, lapses or is removed is a `POLICY`
  [decision record](#decision-records): `policy.grant_added`,
  `policy.grant_expired` or `policy.grant_removed`. Changing a grant's expiry
  records it removed, then added.
- An agent older than grants ignores the list, so it never allows more than the
  allowlist. Environment-variable policies and `EgressPolicy` have no grants.

### Grants file

`GRANTS_PATH` names a second file holding only grants, for a writer that must
not touch the policy, such as the [approval relay](grants.md) or your own
approval tool. Its grants join the policy file's. It needs `dns-strict` with a
default-deny policy.

```yaml
grants:
  - entry: 'tcp/api.example.com:443'
    expires: '2026-12-01T06:30:00Z'
validUntil: '2026-12-01T06:05:00Z'
```

- It is read every second and on `SIGHUP`. A missing file holds no grants.
- It may hold `grants`, and optionally `validUntil`, and nothing else, as one
  YAML document of at most 1 MiB.
- `validUntil`, an RFC 3339 time, stops every grant in the file then, before its
  own `expires`, unless the writer rewrites the file first. A writer that keeps
  it a few minutes ahead makes its grants lapse soon after it stops, however it
  stops. Without it, each grant lasts until its `expires`. A grant stopped this
  way logs `policy.grant_expired` with a `reason`; moving `validUntil` later
  records no change.
- `grantsHash` is reported only once the DNS proxy is listening, so a writer
  never confirms grants the agent cannot yet enforce.
- Its writer is trusted less than the policy's, so each grant must be one exact
  host with a protocol and port (`tcp/host:port`; a bare host would open every
  port) and expire within 24 hours, and the file holds at most 1,000 grants.
- A file that breaks a rule grants nothing and logs `policy.grants_rejected`. It
  never holds back a policy change.
- `g0efilter status`, run in the agent's container, prints its health as JSON;
  `grantsHash` is the SHA-256 of the grants file in force, so a writer can
  confirm its file applied.
- Mount its directory, not the file, so a writer's atomic replace reaches the
  agent.
- It is ignored, with a warning, where the policy file is not watched: under
  learning mode or an environment-variable policy.

## Default-allow denylist

Set `default_action: 'allow'` to allow traffic unless it matches the denylist. An
allowlist match always wins.

```yaml
default_action: 'allow'
allowlist:
  domains:
    - 'api.github.com'
denylist:
  ips:
    - '192.168.0.0/16'
  domains:
    - '*.github.com'
    - '*.doubleclick.net'
```

Changing `default_action` live-reloads with the rest of the policy. The denylist
is ignored when the action is `deny`.

## Learning mode

Set `LEARNING_MODE=true` to allow all traffic and append new domains or
destination IPs to the policy. Review the result before returning to
enforcement.

## Audit mode

Set `ENFORCE=audit` to allow traffic while logging decisions that enforcement
would block. Audit mode does not change the policy file.

## Decision records

Set `DECISION_LOG_FILE` to write policy decisions as JSON Lines. It includes
allowed decisions even when the terminal log level hides them. These fields are
a stable contract; tests fail if a record loses one:

| Field | Records | Meaning |
| --- | --- | --- |
| `time` | all | When the decision was made, RFC 3339 in UTC |
| `level` | all | Log level, such as `INFO` or `WARN` |
| `event` | all | Event name, such as `dns.blocked` |
| `action` | all | `ALLOWED`, `BLOCKED`, `AUDIT` or `POLICY` |
| `component` | all | `dns`, `https`, `http`, `nflog` or `policy` |
| `mode` | all | Filter mode in force: `https`, `dns` or `dns-strict` |
| `host` | dns, https, http, policy | DNS question name, TLS SNI, HTTP `Host` or grant name; empty when the client sent none |
| `source_ip`, `source_port` | dns, https, http, nflog | Client address; nflog omits a port its protocol lacks |
| `protocol`, `destination_ip`, `destination_port` | https, http, nflog | Destination, when the original destination is known |
| `qname`, `qtype` | dns | DNS question name and type |
| `entry`, `expires` | policy | The grant as written, and when it lapses in UTC |

- `BLOCKED` records add `alert: true`. `https` and `http` refusals and audits add
  `reason`.
- DNS records carry no port or protocol: a lookup does not say where the client
  will connect.
- Other fields may appear and are not part of the contract. Every value a client
  controls is sanitised, but treat it as untrusted.
- The file rotates by renaming, so a reader following it must reopen it by name
  (`tail -F`, not `tail -f`).

See [example policies](../examples/policy/) for complete files.
