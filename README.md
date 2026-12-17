# slice - P stands for pwned

A Rust prototype of a SOCKS5 proxy whose outer transport is TLS 1.3 with an external PSK (OpenSSL), with an XTLS Vision-style per-direction **splice**: once a direction starts carrying inner TLS application data, it switches to raw TCP passthrough, leaving the inner TLS as the only encryption on the wire.

> Experimental and unaudited. Do not use it to protect real traffic yet.

## Quick start

```sh
cargo build --release
openssl rand -hex 32    # master secret, same on both sides
```

Server (`examples/server.toml`):

```toml
mode = "server"
listen = "0.0.0.0:8443"
master_secret = "<32-byte hex>"
padding = true
udp = true
users = ["alice", "bob"]
```

Client (`examples/client.toml`):

```toml
mode = "client"
listen = "127.0.0.1:1080"
master_secret = "<same 32-byte hex>"
padding = true
udp = true
server = "proxy.example:8443"
user = "alice"
decoy_sni = "www.cloudflare.com"
```

`listen` is the TLS-PSK listener on the server and the SOCKS5 listener on the client.

```sh
target/release/slice server --config server.toml
target/release/slice client --config client.toml

curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

## Configuration

With unspecified `--config` slice searches for config files in this order:

1. `SLICE_CONFIG` environment variable
2. `./config.toml`
3. `<executable dir>/config.toml`
4. `$XDG_CONFIG_HOME/slice/config.toml`, else `~/.config/slice/config.toml`
5. `/etc/slice/config.toml`

With no CLI subcommand, the config's `mode` is used; the CLI overrides it with a warning, and startup fails if neither is set. The loaded path is logged, and a warning is printed if the file is group- or world-readable.

Set `SLICE_TRACE=1` to log splice and UDP-association transitions to stderr.

## UDP and DNS

The client accepts SOCKS5 **UDP ASSOCIATE** (as Xray's SOCKS outbound sends it) and relays UDP through the same TCP/TLS-PSK tunnel. The client↔server leg is always TCP; there is no raw UDP on the wire.

- Destination port **53** keeps the dedicated DNS path: each query opens a fresh tunnel to the **same resolver IP/host and port 53**, rewritten as DNS-over-TCP (two-byte length prefix). If the upstream fails or times out, the client returns `SERVFAIL`.
- Every other UDP port (including 443/QUIC, DTLS, WebRTC/STUN, ...) is forwarded as `UDP_DATA` frames over one persistent UDP-mode tunnel per association. The tunnel is created lazily on the first non-53 datagram; the server resolves domain targets and uses one IPv4 and one IPv6 UDP socket per association, so the server-side source port stays stable for the lifetime of the association (needed for DTLS). Server replies are only forwarded from addresses the association has sent to.
- Datagrams up to the full 65,507-byte UDP payload are supported. Both ends keep bounded queues and drop on overflow rather than stalling the tunnel.
- The local UDP socket is bound to the client's local address on an ephemeral port, accepts packets only from the SOCKS peer IP, rejects fragmented datagrams (`FRAG != 0`), and is tied to the TCP control connection: closing the control connection closes the association and its tunnel.
- Set `udp = false` (default `true`) on the client to drop all non-53 UDP, or on the server to reject UDP associations. DNS/53 keeps working either way.
- Compatibility: an older server that does not know `UDP_ASSOCIATE` closes the tunnel; the client logs it and disables general UDP for that association while DNS/53 continues to work.

Because UDP frames share the TCP tunnel, large or bursty UDP traffic can experience TCP head-of-line blocking and is subject to TCP flow control. DNS-over-TCP to the resolver is plaintext on the server side; use DoT/DoH there separately if that hop must be encrypted.

## How it works

1. The client accepts SOCKS5 CONNECT or UDP ASSOCIATE (no auth; IPv4, IPv6 or domain).
2. For CONNECT, it performs a TLS 1.3 external-PSK handshake with the server: `TLS_AES_128_GCM_SHA256`, `psk_dhe_ke` (X25519, for forward secrecy), a per-user PSK and opaque ticket-like identity, no certificates.
3. The target request is sent inside the outer TLS as `[u8 type][u32 len][payload]`. Frame types: `REQUEST`, `DATA`, `SPLICE`, `STATUS`, `UDP_ASSOCIATE`, `UDP_DATA`.
4. If the application's first bytes are a TLS handshake record (`0x16 0x03 0x0x`), the connection is marked splice-eligible in `REQUEST`.
5. **Encapsulated phase:** inner handshake bytes and non-TLS traffic travel as `DATA` frames. Each payload starts with a 4-byte real length and, with `padding = true`, is zero-padded to a size class (512 to 16384 bytes, doubling). Padding is done at the frame layer because OpenSSL does not expose TLS 1.3 record padding.
6. **Splice:** independently in each direction, when a source read begins with `0x17`, the sender writes and flushes a `SPLICE` frame, then sends that chunk and everything after it raw over TCP. The peer drains buffered plaintext and any raw bytes OpenSSL read ahead, then forwards verbatim.
7. Non-TLS connections stay encapsulated for their lifetime.
8. SOCKS5 half-close is supported: `close_notify` when encapsulated, TCP FIN when spliced.
9. UDP ASSOCIATE keeps DNS/53 on fresh per-query DNS-over-TCP tunnels and relays all other UDP over one lazy, persistent VPN-like UDP-mode tunnel per association as described above.

The inner TLS is never terminated by either end of the proxy. After splice, the server only copies ciphertext.

OpenSSL never owns the socket: each connection uses two memory BIOs, so splicing can stop feeding OpenSSL at an exact record boundary. The external-PSK callbacks use a small unsafe `openssl-sys` shim, since the safe `openssl` crate only exposes TLS 1.2 PSK callbacks.

## Build options

```sh
cargo build --release                                              # bundled static OpenSSL 3.6.3 (default)
cargo build --release --no-default-features --features vendored    # OpenSSL from source
OPENSSL_DIR=/usr OPENSSL_STATIC=0 cargo build --release --no-default-features --features system  # system OpenSSL
```

- The default uses the libraries in `vendor/openssl` (`x86_64-unknown-linux-gnu` only) and needs just a C linker, so it builds in minimal containers such as `ghcr.io/parkervcp/yolks:rust_latest` (Pterodactyl).
- `vendored` needs `make`, `perl` and a C compiler.
- `system` honours `OPENSSL_DIR` and `OPENSSL_STATIC`, overriding the defaults in `.cargo/config.toml`.

Built and tested with Rust 1.100.

## Tests

```sh
cargo test
```

- Unit: HKDF (RFC 5869) and HMAC-SHA256 (RFC 4231) vectors, request/frame codecs, config parsing, mode resolution and discovery order
- Padding round-trip
- PSK handshake interop with `openssl s_client` and `openssl s_server`
- SOCKS5 echo (250 KB) with half-close
- Splice in both directions, including coalesced and split records
- Wrong-PSK rejection
- UDP ASSOCIATE: DNS-over-TCP coexistence, general UDP echo with stable server source port, server-initiated datagrams, 32 KiB datagrams, server-side domain resolution, control-connection teardown, `udp = false` on either side, and `SERVFAIL` on upstream failure
- A real TLS target through `curl` (skipped if `openssl` or `curl` is missing)
- A real DNS query through Xray's SOCKS UDP outbound (manual test)

## Limitations

- No decoy HTTPS fallback: clients with unknown PSK identities are simply closed.
- No session tickets, 0-RTT or KeyUpdate.
- One SOCKS connection per outer TLS connection; no multiplexing.
- UDP ASSOCIATE carries UDP inside the TCP tunnel; there is no raw UDP transport, and UDP traffic is subject to TCP head-of-line blocking. DNS/53 always uses the DNS-over-TCP path. Server-side UDP source-port stability lasts only for the association lifetime.
- The splice trigger is a first-byte heuristic, not a TLS record parser. A false positive splices early; bytes are still relayed unchanged.
- Padding stops once a direction is spliced.
- Only `TLS_AES_128_GCM_SHA256` with X25519 is supported.
