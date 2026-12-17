# slice

_P stands for pwned._

A Rust prototype of a SOCKS5 proxy whose outer transport is a TLS 1.3 external-PSK
connection implemented with OpenSSL, with a Vision-style per-direction **splice**: the
outer TLS only wraps the inner TLS handshake records; once a direction starts carrying
inner encrypted records (content type `0x17`), that direction switches to raw TCP
passthrough so the inner TLS is the only encryption on the wire.

> Experimental prototype; it has not been audited. Use it for experiments, not for
> protecting real traffic yet.

## What it does

1. Client accepts SOCKS5 CONNECT (no-auth, IPv4/IPv6/domain).
2. Client connects to the proxy server and performs a TLS 1.3 external-PSK handshake:
   - `TLS_AES_128_GCM_SHA256`, `psk_dhe_ke` (X25519 ECDHE for forward secrecy)
   - per-user PSK and opaque ticket-like identity derived from a shared `master_secret`
   - no certificates, no PKI
3. Client sends the target request inside the outer TLS, framed as:
   `[u8 type][u32 len][payload]` with frame types `REQUEST`, `DATA`, `SPLICE`, `STATUS`.
4. If the first bytes from the local app are a TLS handshake record (`0x16 0x03 0x0x`),
   the connection is marked splice-eligible and the server is told so in `REQUEST`.
5. **Encapsulated phase:** inner handshake bytes and any non-TLS traffic travel as
   `DATA` frames inside outer TLS. Each `DATA` payload starts with a 4-byte real-length
   prefix and, when `padding = true`, is zero-padded to the next size class
   (512/1024/2048/4096/8192/16384 bytes); the receiver strips the padding using the
   real length. (OpenSSL does not expose TLS 1.3 record-layer padding, so padding is
   done at the frame layer.)
6. **Splice:** in each direction independently, when a source read begins with
   `0x17` (TLS ApplicationData record), the sender writes a `SPLICE` frame inside its
   own outer TLS record, flushes it, then writes that chunk and all following bytes
   **raw** over TCP. The peer reads the `SPLICE` frame, switches that direction to raw
   TCP, drains any buffered plaintext and any raw bytes OpenSSL had already read ahead
   into its memory BIO, and forwards them verbatim. The outer TLS keys are no longer
   used in that direction.
7. Non-TLS connections simply stay encapsulated in outer TLS for their lifetime.
8. SOCKS5 half-close is supported; encapsulated EOF uses TLS `close_notify`, spliced
   EOF uses a plain TCP FIN.

The inner TLS handshake is never terminated by the client or the server; after splice,
the proxy server only copies ciphertext between the client and the target.

## Build & run

```sh
cargo build --release                                        # default: bundled static OpenSSL
cargo build --release --no-default-features --features vendored  # build OpenSSL from source
OPENSSL_DIR=/usr OPENSSL_STATIC=0 cargo build --release --no-default-features --features system  # link system OpenSSL
```

By default the build links the prebuilt static OpenSSL 3.6.3 libraries bundled in
`vendor/openssl` (headers + `libssl.a`/`libcrypto.a`, for
`x86_64-unknown-linux-gnu`). Only the C linker is required — no `make`, `perl`,
`pkg-config`, or system OpenSSL installation. This makes `cargo build --release` work
inside minimal containers such as `ghcr.io/parkervcp/yolks:rust_latest` for Pterodactyl.

`--features vendored` builds OpenSSL from source instead (needs `make`, `perl`, and a C
compiler). The `system` feature links the system OpenSSL; set `OPENSSL_DIR` /
`OPENSSL_STATIC` in the environment to override the bundled defaults in
`.cargo/config.toml`.

The outer TLS is driven through the `openssl` crate plus a small `openssl-sys` FFI shim
for TLS 1.3 external-PSK callbacks. OpenSSL never owns the socket: each connection uses
two memory BIOs, and the async relay pumps bytes between the socket halves and those
BIOs. That lets the splice stop feeding OpenSSL at an exact record boundary and preserve
any raw bytes that arrived coalesced after the `SPLICE` record.

Generate a 32-byte master secret:

```sh
openssl rand -hex 32
```

Both modes use the same config schema. `listen` has mode-specific semantics:
client = SOCKS5 listener, server = TLS-PSK proxy listener.

`config.toml` (server); also in `examples/server.toml`:

```toml
mode = "server"                 # optional when a CLI subcommand is given
listen = "0.0.0.0:8443"
master_secret = "<32-byte hex>"
padding = true
users = ["alice", "bob"]
```

`config.toml` (client); also in `examples/client.toml`:

```toml
mode = "client"                 # optional when a CLI subcommand is given
listen = "127.0.0.1:1080"
master_secret = "<same 32-byte hex>"
padding = true
server = "proxy.example:8443"
user = "alice"
decoy_sni = "www.cloudflare.com"
```

```sh
# explicit path and mode
target/release/slice server --config server.toml
target/release/slice client --config client.toml

# no CLI args: discovers config and uses its 'mode'
cd /path/to/config-dir && /path/to/slice
```

Config discovery order (first existing file wins; `--config` is explicit and must exist):

1. `--config PATH`
2. `SLICE_CONFIG` env var
3. `./config.toml`
4. `<executable dir>/config.toml`
5. `$XDG_CONFIG_HOME/slice/config.toml`, else `~/.config/slice/config.toml`
6. `/etc/slice/config.toml`

CLI mode overrides config `mode` (with a warning); if neither is set, startup fails.
The loaded path is logged, and a permission warning is printed if the config is
group/world-readable.

Then point a SOCKS5 client at `127.0.0.1:1080`, for example:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

Set `SLICE_TRACE=1` to log splice transitions to stderr.

## Tooling

Built and tested with the host Rust toolchain (`cargo`/`rustc` 1.100). The default
build links the bundled prebuilt static OpenSSL (requires only a C linker); the
`vendored` feature builds OpenSSL from source instead, and `system` links the system
OpenSSL. OpenSSL is also used by the interop tests (`openssl s_client` /
`openssl s_server`).

```sh
cargo test
```

Tests cover:

- HKDF RFC 5869 vector and request/frame codecs (unit)
- Unified config parsing/validation, mode resolution, discovery order (unit)
- HMAC-SHA256 RFC 4231 vector and request/frame codecs (unit)
- DATA-frame size-class padding round-trip (unit + transport)
- TLS 1.3 PSK handshake interop with `openssl s_client` and `openssl s_server`
- SOCKS5 plaintext echo with 250 KB transfer and half-close
- Synthetic TLS handshake + `0x17` flow that trips splice in both directions
- Coalesced `SPLICE` record + raw bytes and frames split across TLS records
- Wrong-PSK rejection
- Real TLS target through `curl --socks5-hostname` (skipped if `openssl`/`curl` missing)

## Limitations / next steps

- No decoy HTTPS fallback for unknown PSK identities (invalid clients are closed).
- No session tickets/0-RTT for the static PSK; no KeyUpdate support.
- One SOCKS connection per outer TLS connection; no multiplexing, no UDP.
- Splice trigger is a first-byte heuristic on read chunks, not a full inner TLS record
  parser. A chunk-boundary false positive only means splicing slightly early; bytes are
  still relayed unchanged and the inner TLS session continues to work.
- Padding applies only while encapsulated (at the frame layer); after splice the inner
  records go out unmodified.
- Outer transport is restricted to TLS 1.3 external PSK with
  `TLS_AES_128_GCM_SHA256` and X25519, sized for this protocol rather than arbitrary
  TLS 1.3 peers; there is no decoy HTTPS fallback.
- TLS 1.3 external-PSK callbacks live in a small unsafe `openssl-sys` FFI shim because
  the safe `openssl` crate only exposes TLS 1.2 PSK callbacks.
