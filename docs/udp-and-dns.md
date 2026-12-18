# UDP and DNS

The client accepts SOCKS5 **UDP ASSOCIATE** (as Xray's SOCKS outbound sends it) and relays UDP through the same TCP/TLS-PSK tunnel. The client↔server leg is always TCP; there is no raw UDP on the wire.

## Routing applies first

Each datagram is matched against the client routing table using its destination and protocol `udp`; see [Routing](routing.md). The `proxy` outbound (the default) behaves as described below. `direct` sends raw local UDP from per-association sockets (stable source ports, contacted-source reply filtering), `socks5` uses a lazy SOCKS5 UDP ASSOCIATE to a named no-auth upstream, and `block` drops the datagram.

For DNS, the rule matches the **resolver endpoint** (IP/host and port), not the queried name.

## DNS on port 53, `proxy` outbound

Destination port **53** keeps the dedicated DNS path: each query opens a fresh tunnel to the **same resolver IP/host and port 53**, rewritten as DNS-over-TCP (two-byte length prefix). If the upstream fails or times out, the client returns `SERVFAIL`.

- Routed to `direct` or `socks5`, port 53 uses that outbound's normal raw UDP path instead (no DNS-over-TCP rewrite); failures just drop and the stub resolver retries.
- Routed to `block`, datagrams are dropped with no synthesized response.

## General UDP, `proxy` outbound

Every other UDP port (including 443/QUIC, DTLS, WebRTC/STUN, ...) is forwarded as `UDP_DATA` frames over one persistent UDP-mode tunnel per association.

- The tunnel is created lazily on the first non-53 datagram.
- The server resolves domain targets and uses one IPv4 and one IPv6 UDP socket per association, so the server-side source port stays stable for the lifetime of the association (needed for DTLS).
- Server replies are only forwarded from addresses the association has sent to.
- Datagrams up to the full 65,507-byte UDP payload are supported.
- Both ends keep bounded queues and drop on overflow rather than stalling the tunnel.

## SOCKS semantics

The local UDP socket is bound to the client's local address on an ephemeral port, accepts packets only from the SOCKS peer IP, rejects fragmented datagrams (`FRAG != 0`), and is tied to the TCP control connection: closing the control connection closes the association and all its outbound state.

## Configuration

`udp` defaults to `true`. Set `udp = false` on the server to reject UDP associations. On the client it disables non-53 UDP for the association; port-53 routing (including `direct` and `socks5`) still works.

## Compatibility and caveats

- An older server that does not know `UDP_ASSOCIATE` closes the tunnel; the client logs it and disables the `proxy` UDP tunnel for that association while DNS/53 and other outbounds continue to work.
- Because UDP frames share the TCP tunnel, large or bursty UDP traffic can experience TCP head-of-line blocking and is subject to TCP flow control.
- There is no raw UDP transport, and server-side UDP source-port stability lasts only for the association lifetime.
- DNS-over-TCP to the resolver is plaintext on the server side; use DoT/DoH there separately if that hop must be encrypted.
- Named `socks5` outbounds have no authentication in this version, and domain targets sent through them are resolved by the upstream (trusted), not locally.
