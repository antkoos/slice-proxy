# How it works

1. The client accepts SOCKS5 CONNECT or UDP ASSOCIATE (no auth; IPv4, IPv6 or domain).
2. For CONNECT, it performs a TLS 1.3 external-PSK handshake with the server: `TLS_AES_128_GCM_SHA256`, `psk_dhe_ke` (X25519, for forward secrecy), a per-user PSK and opaque ticket-like identity, no certificates.
3. The target request is sent inside the outer TLS as `[u8 type][u32 len][payload]`. Frame types: `REQUEST`, `DATA`, `SPLICE`, `STATUS`, `UDP_ASSOCIATE`, `UDP_DATA`.
4. If the application's first bytes are a TLS handshake record (`0x16 0x03 0x0x`), the connection is marked splice-eligible in `REQUEST`.
5. **Encapsulated phase:** inner handshake bytes and non-TLS traffic travel as `DATA` frames. Each payload starts with a 4-byte real length and, with `padding = true`, is zero-padded to a size class (512 to 16384 bytes, doubling). Padding is done at the frame layer because OpenSSL does not expose TLS 1.3 record padding.
6. **Splice:** independently in each direction, when a source read begins with `0x17`, the sender writes and flushes a `SPLICE` frame, then sends that chunk and everything after it raw over TCP. The peer drains buffered plaintext and any raw bytes OpenSSL read ahead, then forwards verbatim.
7. Non-TLS connections stay encapsulated for their lifetime.
8. SOCKS5 half-close is supported: `close_notify` when encapsulated, TCP FIN when spliced.
9. UDP ASSOCIATE routes each datagram client-side by destination; with the default `proxy` outbound, DNS/53 stays on fresh per-query DNS-over-TCP tunnels and all other UDP uses one lazy, persistent UDP-mode tunnel per association, as described in [UDP and DNS](udp-and-dns.md) and [Routing](routing.md).

The inner TLS is never terminated by either end of the proxy. After splice, the server only copies ciphertext.

OpenSSL never owns the socket: each connection uses two memory BIOs, so splicing can stop feeding OpenSSL at an exact record boundary. The external-PSK callbacks use a small unsafe `openssl-sys` shim, since the safe `openssl` crate only exposes TLS 1.2 PSK callbacks.
