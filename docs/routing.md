# Routing

Routing is **client-side only**. The server stays a single-purpose egress: accept TLS-PSK, connect to the requested target, relay. Server configs reject routing fields.

## Outbounds

Built-in names:

| Outbound | Behaviour |
| --- | --- |
| `proxy` (default) | Normal TLS-PSK tunnel to the `server` |
| `direct` | Connect locally without involving the slice server |
| `block` | Refuse locally; nothing is sent |

Named outbounds are no-auth SOCKS5 upstreams (no named slice outbounds):

```toml
[[outbounds]]
name = "local-socks"
type = "socks5"
server = "127.0.0.1:1080"
```

There is no automatic fallback. A failed request is dropped and logged: TCP gets a SOCKS5 failure reply (code `1` for connection/upstream failure, `2` for policy block/refusal), UDP is simply dropped.

## Rules

Rules are evaluated in order; the first match wins, otherwise `default_outbound` (default `"proxy"`).

```toml
default_outbound = "proxy"

[[routes]]
outbound = "direct"
domains = [".lan", "*.corp.example", "exact.example"]
ips = ["10.0.0.0/8", "fd00::/8"]
ports = [80, "8000-8100"]
# protocol = "tcp" | "udp" | "both"   (default: both)
```

- `outbound` — required; a built-in or named outbound.
- `protocol` — `tcp`, `udp`, or `both` (default).
- `domains` — exact (`example.com`), postfix (`.example.com`: apex plus subdomains), or wildcard (`*.example.com`, `tracker*.example.com`; `*` matches any run of characters including dots). Case-insensitive, trailing dots ignored.
- `ips` — literal IP or CIDR.
- `ports` — single port or inclusive `start-end` range.

Within one rule selectors are ANDed and list entries are ORed. Empty/omitted selectors match anything. `domains` only match SOCKS domain targets and `ips` only match SOCKS IP targets; the client does not resolve a domain to match an IP rule.

## UDP and DNS/53

Routing is evaluated per UDP datagram against the destination endpoint (for DNS, the resolver address, not the query name), so one association can mix outbounds.

| Outbound | Non-53 UDP | Port 53 |
| --- | --- | --- |
| `proxy` | Persistent UDP-mode tunnel; lazy | Fresh DNS-over-TCP tunnel per query; `SERVFAIL` on failure |
| `direct` | Raw UDP from per-association sockets | Same raw UDP path, no DNS-over-TCP rewrite |
| `socks5` | Lazy SOCKS5 UDP ASSOCIATE to the upstream | Same upstream UDP relay |
| `block` | Drop + trace log | Drop + trace log; no synthesized `SERVFAIL` |

`udp = false` disables non-53 UDP for the association; port-53 routing (including `direct` and `socks5`) still works.

## Non-global destination guard

Non-global covers loopback, RFC1918, CGNAT, link-local, ULA, unspecified, multicast, and reserved/documentation ranges.

- **Client `proxy`**: refuses literal non-global IP targets. Domain targets are forwarded unchanged; the server resolves and vets them.
- **Client `direct`**: allows local/private targets — that is the point of direct. A warning is printed if `direct` is used with a non-loopback SOCKS listener.
- **Client `socks5`**: refuses literal non-global IP targets. Domain targets are forwarded unchanged; the upstream is trusted to resolve and apply its own policy.
- **Server backstop**: for both TCP and UDP, resolves domain targets in full, refuses the request if any resolved address is non-global, and connects/sends only to a vetted IP. This happens after the TLS-PSK handshake; TCP receives a `STATUS` failure and UDP datagrams are dropped.