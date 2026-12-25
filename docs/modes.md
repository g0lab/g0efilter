# Filter modes

Attached containers share g0efilter's network namespace. Allowed IPs and CIDRs
pass through directly. Other traffic is handled by `FILTER_MODE`.

| Mode | Domain check | Hardcoded IPs blocked? | Best for |
| --- | --- | ---: | --- |
| `https` | Each HTTP request and each HTTPS connection | Unless sent with an allowed name on 80 or 443 | Precise web filtering |
| `dns` | DNS lookup | No | Simple filtering across protocols |
| `dns-strict` | DNS lookup and connection | Yes | Strict domain filtering on any port |

> [!NOTE]
> Workloads must not listen on g0efilter's internal HTTP, HTTPS, or DNS ports.
> The defaults are 65080, 65443, and 65053. The active mode's proxies take only
> traffic g0efilter redirected to them or that arrives on loopback. A query or
> connection sent straight to one of those ports from another host is dropped,
> in audit mode too.

## What each mode guarantees

- Only `dns-strict` ties connections to the addresses allowed names resolved to,
  so use it for untrusted workloads, with a resolver you control: whatever it
  answers for an allowed name opens, special-purpose addresses aside.
- Traffic to the workload's own addresses, loopback included, always passes: in
  `https` mode without the proxies, while the DNS modes still send loopback DNS
  queries to the DNS proxy. A NAT rule that sends it to another host meets the
  policy like any other traffic.
- No mode closes internal ranges on its own: an allowed name that resolves to a
  private address opens it. Where internal ranges must stay closed whatever the
  policy says, add a CNI network policy or an upstream firewall.
- On Kubernetes, [mandatory filtering](kubernetes.md#mandatory-filtering)
  ensures every pod has the sidecar. What a pod may reach still depends on the
  mode, the resolver, and who can change its policy.

## HTTPS mode

g0efilter redirects outbound traffic on ports 80 and 443 to local proxies. It
checks TLS SNI, or the host each HTTP request names, against the policy: the
`Host` header, or the request-target's host where a server routes by that (an
absolute URI or `CONNECT`). Every request on a kept-alive connection is checked.
Refusing one ends the connection once the requests ahead of it are answered, or
after 30 seconds, so a client that pipelined it behind allowed requests still
gets their answers.
TLS is not decrypted.

Allowed connections continue to the original destination. Blocked connections
are reset. Other destination ports are blocked unless their IP is allowed.

This mode works well with CDNs and changing IPs. It only checks domains on ports
80 and 443, and blocks TLS clients that omit SNI under a default-deny policy.

HTTPS mode checks the name a client presents, not the address it connects to: a
workload can send an allowed `Host` or SNI to any address on those ports. Use
`dns-strict` where workloads are untrusted, which allows only addresses that
allowed names resolved to.

No mode sees inside TLS. Once a connection to an allowed name is open, a request
in it can name another site the same CDN or shared host serves (domain
fronting). Only decrypting the traffic could stop that, and g0efilter does not.

## DNS mode

g0efilter redirects TCP and UDP DNS traffic on port 53 to its DNS proxy. Allowed
domains resolve normally. Blocked A and AAAA queries return sinkhole addresses;
other blocked query types return `NXDOMAIN`. A sinkhole answer is cached for
`DNS_BLOCKED_TTL` seconds (60 by default); lower it so a client sees a newly
allowed domain on its next try.

If an unlisted domain resolves to an allowed IP, only its allowed addresses are
returned. This check applies only when the policy contains allowed IPs.

DNS mode works with any protocol, but enforces rules only during lookup.
Hardcoded IPs, cached answers and DNS-over-HTTPS can bypass it.

On Kubernetes the proxy discovers its upstream from the pod's `/etc/resolv.conf`,
so cluster DNS needs no configuration. Loopback nameservers are skipped, because a
pod that inherited a host stub resolver would otherwise forward into its own empty
network namespace. Outside Kubernetes the default is Docker's `127.0.0.11:53`.

Where the host's resolver is not a loopback stub, Docker's resolver forwards from
the container's namespace, so its forwards come back through the proxy from the
container's address. The proxy sends any query from outside loopback to the
upstreams Docker records in `/etc/resolv.conf`, after the same checks, so each
such lookup is logged twice. The workload's own queries to `127.0.0.11` still
reach Docker, so container and service names resolve.

A pod's resolver tries a short name under each search domain first. The proxy
answers `NXDOMAIN` itself for an expansion of an allowed name, such as
`api.example.com.default.svc.cluster.local`, so the resolver goes on to the name
itself; any other refused name still gets the sinkhole.

Set `DNS_UPSTREAMS` (or `dns.upstreams` in the Helm library chart and
`spec.sidecar.dns.upstreams` in an `EgressPolicy`) only to send external lookups
somewhere other than the pod resolver. Cluster-internal and reverse names keep
using the pod resolver either way, so in-cluster Service names keep resolving.

Choosing a resolver is not permission to connect. A cluster name still has to pass
the allowlist, and reaching a Service still needs a rule for its address.

## DNS-strict mode

DNS-strict starts with DNS mode, then adds each allowed A or AAAA answer to a
temporary nftables set. Connections are allowed only when their destination is
in that set or the IP allowlist.

Only the query's own answers are added: in a `NOERROR` reply to an A or AAAA
query, the IN records of that type owned by the query name or by a name on its
CNAME chain (followed for up to 16 hops). Other records reach the client but are
not added.

An answer that is a special-purpose address is never added unless the IP
allowlist covers it: loopback, unspecified and `0.0.0.0/8`, link-local
(including the cloud metadata address `169.254.169.254`), multicast, broadcast,
and the IPv4-mapped forms of these. The reply still reaches the client, and the
agent logs `dns.resolved_ip_refused`.

Use it when allowed domains serve protocols or ports other than HTTP and HTTPS,
but direct-IP and alternate-DNS bypasses must still be blocked.

Entries follow the DNS TTL, with a 60-second minimum and 24-hour maximum, and
never outlive the [grant](policy.md#grants) that allowed them. A later, shorter
answer for the same address never cuts an entry short: another name or a longer
grant may share it. An answer that only grants allow has its TTL lowered to the
time left before the last of them lapses, so the client asks again before its
addresses close. Existing connections survive expiry. A reload that rebuilds
the ruleset clears resolved entries; adding a domain or grant does not.

DNS-strict also:

- Covers all ports and IPv4/IPv6.
- Blocks hardcoded IPs, cached answers, and DNS-over-HTTPS bypasses.
- Requires `default_action: deny`.
- Falls back to DNS mode during learning or default-allow mode.
