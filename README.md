# slice

_P stands for pwned._

A Rust prototype of a SOCKS5 proxy whose outer transport is TLS 1.3 with an external PSK (OpenSSL), with a Vision-style per-direction **splice**: once a direction starts carrying inner TLS application data, it switches to raw TCP passthrough, leaving the inner TLS as the only encryption on the wire.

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
users = ["alice", "bob"]
```

Client (`examples/client.toml`):

```toml
mode = "client"
listen = "127.0.0.1:1080"
master_secret = "<same 32-byte hex>"
padding = true
server = "proxy.example:8443"
user = "alice"
decoy_sni = "www.cloudflare.com"
```

`listen` is the TLS-PSK listener on the server and the SOCKS5 listener on the client.

> **Note:** per-user PSKs are derived from one shared `master_secret`, which every client config contains. Anyone holding it can derive any user's PSK, so `users` does not isolate users from each other.

```sh
target/release/slice server --config server.toml
target/release/slice client --config client.toml

curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

## Configuration

Without `--config`, the first existing file wins:

1. `SLICE_CONFIG` environment variable
2. `./config.toml`
3. `<executable dir>/config.toml`
4. `$XDG_CONFIG_HOME/slice/config.toml`, else `~/.config/slice/config.toml`
5. `/etc/slice/config.toml`

An explicit `--config` path must exist. With no CLI subcommand, the config's `mode` is used; the CLI overrides it with a warning, and startup fails if neither is set. The loaded path is logged, and a warning is printed if the file is group- or world-readable.

Set `SLICE_TRACE=1` to log splice transitions to stderr.

## How it works

1. The client accepts a SOCKS5 CONNECT (no auth; IPv4, IPv6 or domain).
2. It performs a TLS 1.3 external-PSK handshake with the server: `TLS_AES_128_GCM_SHA256`, `psk_dhe_ke` (X25519, for forward secrecy), a per-user PSK and opaque ticket-like identity, no certificates.
3. The target request is sent inside the outer TLS as `[u8 type][u32 len][payload]`. Frame types: `REQUEST`, `DATA`, `SPLICE`, `STATUS`.
4. If the application's first bytes are a TLS handshake record (`0x16 0x03 0x0x`), the connection is marked splice-eligible in `REQUEST`.
5. **Encapsulated phase:** inner handshake bytes and non-TLS traffic travel as `DATA` frames. Each payload starts with a 4-byte real length and, with `padding = true`, is zero-padded to a size class (512 to 16384 bytes, doubling). Padding is done at the frame layer because OpenSSL does not expose TLS 1.3 record padding.
6. **Splice:** independently in each direction, when a source read begins with `0x17`, the sender writes and flushes a `SPLICE` frame, then sends that chunk and everything after it raw over TCP. The peer drains buffered plaintext and any raw bytes OpenSSL read ahead, then forwards verbatim.
7. Non-TLS connections stay encapsulated for their lifetime.
8. SOCKS5 half-close is supported: `close_notify` when encapsulated, TCP FIN when spliced.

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
- A real TLS target through `curl` (skipped if `openssl` or `curl` is missing)

## Limitations

- No decoy HTTPS fallback: clients with unknown PSK identities are simply closed.
- No session tickets, 0-RTT or KeyUpdate.
- One SOCKS connection per outer TLS connection; no multiplexing or UDP.
- The splice trigger is a first-byte heuristic, not a TLS record parser. A false positive splices early; bytes are still relayed unchanged.
- Padding stops once a direction is spliced.
- Only `TLS_AES_128_GCM_SHA256` with X25519 is supported.
