# UDP and DNS

The client accepts SOCKS5 **UDP ASSOCIATE** (as Xray's SOCKS outbound sends it) and relays UDP through the same TCP/TLS-PSK tunnel. The client↔server leg is always TCP; there is no raw UDP on the wire.

## DNS on port 53

Destination port **53** keeps the dedicated DNS path: each query opens a fresh tunnel to the **same resolver IP/host and port 53**, rewritten as DNS-over-TCP (two-byte length prefix). If the upstream fails or times out, the client returns `SERVFAIL`.

## General UDP

Every other UDP port (including 443/QUIC, DTLS, WebRTC/STUN, ...) is forwarded as `UDP_DATA` frames over one persistent UDP-mode tunnel per association.

- The tunnel is created lazily on the first non-53 datagram.
- The server resolves domain targets and uses one IPv4 and one IPv6 UDP socket per association, so the server-side source port stays stable for the lifetime of the association (needed for DTLS).
- Server replies are only forwarded from addresses the association has sent to.
- Datagrams up to the full 65,507-byte UDP payload are supported.
- Both ends keep bounded queues and drop on overflow rather than stalling the tunnel.

## SOCKS semantics

The local UDP socket is bound to the client's local address on an ephemeral port, accepts packets only from the SOCKS peer IP, rejects fragmented datagrams (`FRAG != 0`), and is tied to the TCP control connection: closing the control connection closes the association and its tunnel.

## Configuration

`udp` defaults to `true`. Set `udp = false` on the client to drop all non-53 UDP, or on the server to reject UDP associations. DNS/53 keeps working either way.

## Compatibility and caveats

- An older server that does not know `UDP_ASSOCIATE` closes the tunnel; the client logs it and disables general UDP for that association while DNS/53 continues to work.
- Because UDP frames share the TCP tunnel, large or bursty UDP traffic can experience TCP head-of-line blocking and is subject to TCP flow control.
- There is no raw UDP transport, and server-side UDP source-port stability lasts only for the association lifetime.
- DNS-over-TCP to the resolver is plaintext on the server side; use DoT/DoH there separately if that hop must be encrypted.
