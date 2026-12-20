# slice - P stands for pwned

A Rust prototype of a SOCKS5 proxy whose outer transport is TLS 1.3 with an external PSK (OpenSSL), with an XTLS Vision-style per-direction **splice**: once a direction starts carrying inner TLS application data, it switches to raw TCP passthrough, leaving the inner TLS as the only encryption on the wire.

> Experimental and unaudited. Do not use it to protect real traffic yet.

## Quick start

```sh
cargo build --release
openssl rand -hex 32    # one PSK per user; give each user only their own
```

Server (`examples/server.toml`):

```toml
mode = "server"
listen = "0.0.0.0:8443"
padding = true
udp = true

[[users]]
name = "alice"
psk = "<alice's 32-byte hex>"

[[users]]
name = "bob"
psk = "<bob's 32-byte hex>"
```

Client (`examples/client.toml`):

```toml
mode = "client"
listen = "127.0.0.1:1080"
psk = "<alice's 32-byte hex>"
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

| Key | Modes | Default | Description |
| --- | --- | --- | --- |
| `mode` | both | — | `"client"` or `"server"`; required unless given on the CLI |
| `listen` | both | — | TLS-PSK listener (server) or SOCKS5 listener (client) |
| `psk` | client | — | This user's own 32-byte hex PSK (matches their server `[[users]]` entry) |
| `padding` | both | `true` | Pad encapsulated `DATA` frames to size classes |
| `udp` | both | `true` | Relay general UDP (DNS/53 routing stays active); set `false` to disable non-53 UDP |
| `server` | client | — | Server address |
| `user` | client | — | User name; must match the server `[[users]]` entry |
| `decoy_sni` | client | `www.cloudflare.com` | TLS SNI used for the outer handshake |
| `default_outbound` | client | `"proxy"` | Outbound for unmatched traffic: `proxy`, `direct`, `block`, or a named outbound |
| `[[routes]]` | client | — | Ordered first-match rules: `outbound`, optional `protocol`, `domains`, `ips`, `ports` |
| `[[outbounds]]` | client | — | Named no-auth SOCKS5 upstreams: `name`, `type = "socks5"`, `server` |
| `[[users]]` | server | — | Allowed users: `name` and that user's own `psk` (32-byte hex) |

Each user has an independent pre-shared key; a client config only contains its own user's PSK. The opaque TLS PSK identity is `hex(HMAC-SHA256(psk, "slice-id:<user>"))`, so the server maps identities to the matching user PSK. To revoke a user, remove or rotate their `[[users]]` entry without touching anyone else. `master_secret` was removed; old configs fail with a migration hint.

See [Routing](docs/routing.md) for rule syntax, client-side outbounds, UDP/DNS routing and local-IP guards.

With unspecified `--config`, slice searches for config files in this order:

1. `SLICE_CONFIG` environment variable
2. `./config.toml`
3. `<executable dir>/config.toml`
4. `$XDG_CONFIG_HOME/slice/config.toml`, else `~/.config/slice/config.toml`
5. `/etc/slice/config.toml`

With no CLI subcommand, the config's `mode` is used; the CLI overrides it with a warning, and startup fails if neither is set. The loaded path is logged, and a warning is printed if the file is group- or world-readable.

Set `SLICE_TRACE=1` to log splice and UDP-association transitions to stderr.

## Documentation

- [How it works](docs/how-it-works.md) — handshake, frames, padding, splicing and the OpenSSL memory-BIO setup
- [UDP and DNS](docs/udp-and-dns.md) — DNS-over-TCP on port 53, general UDP relay, compatibility and caveats
- [Routing](docs/routing.md) — client-side rules, outbounds, UDP/DNS routing and non-global guards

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

Covers frame and request codecs, padding, config parsing and discovery, HKDF/HMAC vectors, PSK handshake interop with `openssl s_client`/`s_server`, SOCKS5 CONNECT echo and half-close, two-way splice, wrong-PSK and cross-user rejection, UDP ASSOCIATE (DNS/53 and general UDP), client-side routing (`direct`, `block`, named SOCKS5 TCP/UDP, DNS/53 routing), client/server non-global guards, and a real TLS target through `curl` when `openssl` and `curl` are available.

## Limitations

- No decoy HTTPS fallback: clients with unknown PSK identities are simply closed.
- No session tickets, 0-RTT or KeyUpdate.
- One SOCKS connection per outer TLS connection; no multiplexing.
- UDP is carried inside the TCP tunnel and subject to TCP head-of-line blocking; see [UDP and DNS](docs/udp-and-dns.md).
- The splice trigger is a first-byte heuristic, not a TLS record parser. A false positive splices early; bytes are still relayed unchanged.
- Padding stops once a direction is spliced.
- Only `TLS_AES_128_GCM_SHA256` with X25519 is supported.
