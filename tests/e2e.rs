use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use slice_proxy::config::{ClientConfig, ServerConfig, UserKey};
use slice_proxy::frame::Target;
use slice_proxy::relay::{handle_client, handle_client_with_dns_port, handle_server};
use slice_proxy::socks::{encode_udp_datagram, parse_udp_datagram};

const MASTER_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// Test-only deterministic per-user PSK so existing call sites can keep passing
/// a single seed; the runtime itself only ever sees independent user PSKs.
fn user_psk(seed_hex: &str, user: &str) -> [u8; 32] {
    let seed = decode_hex32(seed_hex);
    slice_proxy::crypto::hmac_sha256(&seed, format!("test-user-psk:{user}").as_bytes())
}

fn decode_hex32(s: &str) -> [u8; 32] {
    let s = s.trim();
    assert_eq!(s.len(), 64, "test key must be 64 hex chars");
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex digit");
    }
    out
}

fn server_users(seed_hex: &str, users: &[&str]) -> Vec<UserKey> {
    users
        .iter()
        .map(|name| UserKey {
            name: (*name).to_string(),
            psk: user_psk(seed_hex, name),
        })
        .collect()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn spawn_slice_server(
    master_hex: &str,
    users: &[&str],
) -> (String, tokio::task::JoinHandle<()>) {
    spawn_slice_server_opts(master_hex, users, true).await
}

async fn spawn_slice_server_opts(
    master_hex: &str,
    users: &[&str],
    udp: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cfg = ServerConfig {
        listen: addr.clone(),
        users: server_users(master_hex, users),
        padding: true,
        udp,
        test_allow_non_global: true,
    };
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle_server(stream, &cfg).await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_slice_client(
    proxy: &str,
    user: &str,
    master_hex: &str,
) -> (String, tokio::task::JoinHandle<()>) {
    let psk = user_psk(master_hex, user);
    spawn_slice_client_psk(proxy, user, psk).await
}

async fn spawn_slice_client_psk(
    proxy: &str,
    user: &str,
    psk: [u8; 32],
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cfg = ClientConfig {
        listen: addr.clone(),
        server: proxy.to_string(),
        user: user.to_string(),
        psk,
        padding: true,
        udp: true,
        routing: slice_proxy::routing::RoutingTable::build(None, &[], &[]).unwrap(),
        decoy_sni: "www.example.com".to_string(),
        test_allow_non_global: true,
    };
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle_client(stream, &cfg).await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_slice_client_with_dns_port(
    proxy: &str,
    user: &str,
    master_hex: &str,
    dns_port: u16,
) -> (String, tokio::task::JoinHandle<()>) {
    spawn_slice_client_with_dns_port_opts(proxy, user, master_hex, dns_port, true).await
}

async fn spawn_slice_client_with_dns_port_opts(
    proxy: &str,
    user: &str,
    master_hex: &str,
    dns_port: u16,
    udp: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cfg = ClientConfig {
        listen: addr.clone(),
        server: proxy.to_string(),
        user: user.to_string(),
        psk: user_psk(master_hex, user),
        padding: true,
        udp,
        routing: slice_proxy::routing::RoutingTable::build(None, &[], &[]).unwrap(),
        decoy_sni: "www.example.com".to_string(),
        test_allow_non_global: true,
    };
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle_client_with_dns_port(stream, &cfg, dns_port).await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_echo_server() -> (String, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    (addr.ip().to_string(), addr.port())
}

async fn socks_connect(proxy: &str, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "bad socks method reply",
        ));
    }
    let mut req = vec![5u8, 1, 0];
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(1);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(4);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        req.push(3);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("socks request failed with code {}", reply[1]),
        ));
    }
    Ok(s)
}

async fn read_exact_to(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read_exact");
    buf
}

#[tokio::test]
async fn plaintext_roundtrip_and_half_close() {
    let (echo_host, echo_port) = spawn_echo_server().await;
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;

    let mut s = socks_connect(&socks, "localhost", echo_port).await.unwrap();
    let _ = echo_host;

    let mut data = vec![0u8; 250_000];
    let mut x = 0x1234_5678u32;
    for b in data.iter_mut() {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (x >> 24) as u8;
    }
    s.write_all(&data).await.unwrap();
    let got = read_exact_to(&mut s, data.len()).await;
    assert_eq!(got, data);

    // Half close: our write EOF must propagate to the echo server, which then
    // closes its write side, which must propagate back as EOF on the SOCKS socket.
    s.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest))
        .await
        .expect("eof timeout")
        .expect("eof read");
    assert!(rest.is_empty());
}

#[tokio::test]
async fn synthetic_tls_flow_splices_both_directions() {
    let client_hs: &[u8] = b"\x16\x03\x01\x00\x04\x01\x00\x00\x00";
    let server_hs: &[u8] = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00";
    let client_app: &[u8] = b"\x17\x03\x03\x00\x05hello";
    let server_app: &[u8] = b"\x17\x03\x03\x00\x05world";
    let client_more: &[u8] = b"\x17\x03\x03\x00\x04more";
    let server_more: &[u8] = b"\x17\x03\x03\x00\x04done";

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let target = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];

        s.read_exact(&mut buf[..client_hs.len()]).await.unwrap();
        assert_eq!(&buf[..client_hs.len()], client_hs);
        s.write_all(server_hs).await.unwrap();

        s.read_exact(&mut buf[..client_app.len()]).await.unwrap();
        assert_eq!(&buf[..client_app.len()], client_app);
        s.write_all(server_app).await.unwrap();

        s.read_exact(&mut buf[..client_more.len()]).await.unwrap();
        assert_eq!(&buf[..client_more.len()], client_more);
        s.write_all(server_more).await.unwrap();

        let mut end = [0u8; 1];
        let n = s.read(&mut end).await.unwrap();
        assert_eq!(n, 0, "expected client FIN after raw splice");
        let _ = s.shutdown().await;
    });

    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;
    let mut s = socks_connect(&socks, "127.0.0.1", target_port)
        .await
        .unwrap();

    s.write_all(client_hs).await.unwrap();
    let got = read_exact_to(&mut s, server_hs.len()).await;
    assert_eq!(got, server_hs);

    s.write_all(client_app).await.unwrap();
    let got = read_exact_to(&mut s, server_app.len()).await;
    assert_eq!(got, server_app);

    s.write_all(client_more).await.unwrap();
    let got = read_exact_to(&mut s, server_more.len()).await;
    assert_eq!(got, server_more);

    s.shutdown().await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest))
        .await
        .expect("eof timeout")
        .expect("eof read");
    assert!(rest.is_empty());
    tokio::time::timeout(Duration::from_secs(5), target)
        .await
        .expect("target timeout")
        .expect("target panicked");
}

#[tokio::test]
async fn per_user_psks_are_independent() {
    let (_echo_host, echo_port) = spawn_echo_server().await;
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice", "bob"]).await;

    // Each user works with their own PSK.
    let (alice_socks, _ca) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        socks_connect(&alice_socks, "127.0.0.1", echo_port).await
    })
    .await
    .expect("alice timeout");
    assert!(res.is_ok(), "alice should authenticate with her own PSK");

    let (bob_socks, _cb) = spawn_slice_client(&proxy, "bob", MASTER_HEX).await;
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        socks_connect(&bob_socks, "127.0.0.1", echo_port).await
    })
    .await
    .expect("bob timeout");
    assert!(res.is_ok(), "bob should authenticate with his own PSK");

    // Alice's PSK cannot be used under bob's name, and bob's PSK under alice's.
    let (cross_name, _cn) =
        spawn_slice_client_psk(&proxy, "bob", user_psk(MASTER_HEX, "alice")).await;
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        socks_connect(&cross_name, "127.0.0.1", echo_port).await
    })
    .await
    .expect("cross-name timeout");
    assert!(res.is_err(), "alice's PSK must not work as bob");

    let (cross_psk, _cp) =
        spawn_slice_client_psk(&proxy, "alice", user_psk(MASTER_HEX, "bob")).await;
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        socks_connect(&cross_psk, "127.0.0.1", echo_port).await
    })
    .await
    .expect("cross-psk timeout");
    assert!(res.is_err(), "bob's PSK must not work as alice");
}

#[tokio::test]
async fn wrong_psk_is_rejected() {
    let (_echo_host, echo_port) = spawn_echo_server().await;
    let other_master = "ff".repeat(32);
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", &other_master).await;

    let res = tokio::time::timeout(Duration::from_secs(5), async {
        socks_connect(&socks, "127.0.0.1", echo_port).await
    })
    .await
    .expect("timeout");
    assert!(res.is_err(), "wrong PSK must not produce a working tunnel");
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    q
}

fn dns_response(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    r[2] = 0x81; // QR + RD
    r[3] = 0x80; // RA, NOERROR
    r[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    r.extend_from_slice(&[
        0xc0, 0x0c, // pointer to question name
        0x00, 0x01, // A
        0x00, 0x01, // IN
        0x00, 0x00, 0x00, 0x3c, // TTL 60
        0x00, 0x04, // RDLENGTH
        93, 184, 216, 34,
    ]);
    r
}

async fn spawn_fake_dns_tcp_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut len = [0u8; 2];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                if s.read_exact(&mut q).await.is_err() {
                    return;
                }
                let r = dns_response(&q);
                let _ = s.write_all(&(r.len() as u16).to_be_bytes()).await;
                let _ = s.write_all(&r).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, handle)
}

async fn spawn_udp_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                return;
            };
            // Reply with the server's source port followed by the payload so
            // tests can verify the server-side UDP source port is stable.
            let mut reply = Vec::with_capacity(4 + n);
            reply.extend_from_slice(&src.port().to_be_bytes());
            reply.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&reply, src).await;
        }
    });
    (addr, handle)
}

async fn spawn_udp_push_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let Ok((_, src)) = sock.recv_from(&mut buf).await else {
            return;
        };
        let _ = sock.send_to(b"server-push", src).await;
    });
    (addr, handle)
}

async fn socks_udp_associate(proxy: &str) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "bad SOCKS method reply",
        ));
    }
    // UDP ASSOCIATE with 0.0.0.0:0, exactly what Xray sends.
    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "bad SOCKS version",
        ));
    }
    if hdr[1] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("SOCKS UDP ASSOCIATE failed with code {}", hdr[1]),
        ));
    }
    let addr = match hdr[3] {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            )
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(o)),
                u16::from_be_bytes([b[16], b[17]]),
            )
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("bad BND address type {other}"),
            ));
        }
    };
    Ok((s, addr))
}

#[tokio::test]
async fn udp_associate_dns_and_general_udp_coexist_and_control_close() {
    let (dns_addr, dns_task) = spawn_fake_dns_tcp_server().await;
    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) =
        spawn_slice_client_with_dns_port(&proxy, "alice", MASTER_HEX, dns_addr.port()).await;

    let (control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    assert_eq!(relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(relay_addr.port(), 0);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_target = Target::Ip(dns_addr);
    let q1 = dns_query(0x1234, "example.com");
    let pkt1 = encode_udp_datagram(&dns_target, &q1).unwrap();
    udp.send_to(&pkt1, relay_addr).await.unwrap();

    let mut buf = [0u8; 65_535];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("DNS response timed out")
        .unwrap();
    assert_eq!(from, relay_addr);
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, dns_target);
    assert_eq!(reply.payload, dns_response(&q1));

    // General UDP now goes through a persistent UDP-mode tunnel.
    let echo_target = Target::Ip(echo_addr);
    let pkt = encode_udp_datagram(&echo_target, b"hello").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("general UDP response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, echo_target);
    assert_eq!(&reply.payload[2..], b"hello");
    let first_port = u16::from_be_bytes([reply.payload[0], reply.payload[1]]);

    let pkt = encode_udp_datagram(&echo_target, b"again").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("second general UDP response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(&reply.payload[2..], b"again");
    let second_port = u16::from_be_bytes([reply.payload[0], reply.payload[1]]);
    assert_eq!(
        first_port, second_port,
        "server-side UDP source port must stay stable for the association"
    );

    // DNS still uses the DNS-over-TCP path on the same association.
    let q2 = dns_query(0x5678, "example.org");
    let pkt2 = encode_udp_datagram(&dns_target, &q2).unwrap();
    udp.send_to(&pkt2, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("second DNS response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.payload, dns_response(&q2));

    // Closing the TCP control connection must close the UDP relay.
    drop(control);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pkt = encode_udp_datagram(&echo_target, b"after-close").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let none = tokio::time::timeout(Duration::from_millis(400), udp.recv_from(&mut buf)).await;
    assert!(
        none.is_err(),
        "UDP relay must close with the control TCP connection"
    );
    dns_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn udp_associate_forwards_server_initiated_datagrams() {
    let (push_addr, push_task) = spawn_udp_push_server().await;
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;
    let (control, relay_addr) = socks_udp_associate(&socks).await.unwrap();

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ip(push_addr);
    let pkt = encode_udp_datagram(&target, b"go").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("server-initiated datagram timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, target);
    assert_eq!(reply.payload, b"server-push");

    drop(control);
    push_task.abort();
}

#[tokio::test]
async fn udp_associate_large_datagram_roundtrip() {
    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;
    let (control, relay_addr) = socks_udp_associate(&socks).await.unwrap();

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ip(echo_addr);
    let payload = vec![0x5au8; 32 * 1024];
    let pkt = encode_udp_datagram(&target, &payload).unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut buf = vec![0u8; 65_535];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("large UDP response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, target);
    assert_eq!(&reply.payload[2..], &payload[..]);

    drop(control);
    echo_task.abort();
}

#[tokio::test]
async fn udp_associate_resolves_domain_targets_server_side() {
    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;
    let (control, relay_addr) = socks_udp_associate(&socks).await.unwrap();

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Domain("localhost".to_string(), echo_addr.port());
    let pkt = encode_udp_datagram(&target, b"by-name").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("domain-target UDP response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, Target::Ip(echo_addr));
    assert_eq!(&reply.payload[2..], b"by-name");

    drop(control);
    echo_task.abort();
}

#[tokio::test]
async fn udp_associate_client_udp_false_keeps_dns_only() {
    assert_udp_disabled_case(true, false).await;
}

#[tokio::test]
async fn udp_associate_server_udp_false_keeps_dns_only() {
    assert_udp_disabled_case(false, true).await;
}

async fn assert_udp_disabled_case(server_udp: bool, client_udp: bool) {
    let (dns_addr, dns_task) = spawn_fake_dns_tcp_server().await;
    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let (proxy, _sh) = spawn_slice_server_opts(MASTER_HEX, &["alice"], server_udp).await;
    let (socks, _ch) = spawn_slice_client_with_dns_port_opts(
        &proxy,
        "alice",
        MASTER_HEX,
        dns_addr.port(),
        client_udp,
    )
    .await;

    let (control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 4096];

    // DNS/53 must work regardless of the udp flag.
    let dns_target = Target::Ip(dns_addr);
    let query = dns_query(0x1111, "still.works");
    let pkt = encode_udp_datagram(&dns_target, &query).unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("DNS response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.payload, dns_response(&query));

    // Non-DNS UDP must not be relayed.
    let echo_target = Target::Ip(echo_addr);
    let pkt = encode_udp_datagram(&echo_target, b"must-not-pass").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let none = tokio::time::timeout(Duration::from_millis(400), udp.recv_from(&mut buf)).await;
    assert!(
        none.is_err(),
        "non-DNS UDP must be dropped when udp is disabled"
    );

    // The association survives and DNS still works.
    let query2 = dns_query(0x2222, "second.test");
    let pkt = encode_udp_datagram(&dns_target, &query2).unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("second DNS response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.payload, dns_response(&query2));

    drop(control);
    dns_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn udp_associate_returns_servfail_when_upstream_fails() {
    // A TCP "DNS server" that accepts and immediately closes.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fail_addr = listener.local_addr().unwrap();
    let fail_task = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            drop(s);
        }
    });

    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) =
        spawn_slice_client_with_dns_port(&proxy, "alice", MASTER_HEX, fail_addr.port()).await;
    let (control, relay_addr) = socks_udp_associate(&socks).await.unwrap();

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ip(fail_addr);
    let query = dns_query(0x9abc, "failure.test");
    let pkt = encode_udp_datagram(&target, &query).unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(6), udp.recv_from(&mut buf))
        .await
        .expect("SERVFAIL response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, target);
    assert_eq!(reply.payload, slice_proxy::dns::servfail(&query).unwrap());
    assert_eq!(reply.payload[3] & 0x0f, 0x02);
    assert_eq!(reply.payload[2] & 0x80, 0x80);

    drop(control);
    fail_task.abort();
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_tcp(addr: &str) -> bool {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn real_tls_via_curl_splices_if_tools_available() {
    if Command::new("openssl").arg("version").output().is_err()
        || Command::new("curl").arg("--version").output().is_err()
    {
        eprintln!("openssl/curl not available; skipping");
        return;
    }
    let tls_port = free_port();
    let tls_addr = format!("127.0.0.1:{tls_port}");
    let dir = std::env::temp_dir();
    let key = dir.join(format!("slice-e2e-{tls_port}.key"));
    let cert = dir.join(format!("slice-e2e-{tls_port}.crt"));
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let _guard = ChildGuard(
        Command::new("openssl")
            .args([
                "s_server", "-accept", &tls_addr, "-tls1_3", "-www", "-quiet",
            ])
            .arg("-cert")
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(wait_tcp(&tls_addr).await, "openssl s_server did not start");

    let (proxy, _sh) = spawn_slice_server(MASTER_HEX, &["alice"]).await;
    let (socks, _ch) = spawn_slice_client(&proxy, "alice", MASTER_HEX).await;

    let url = format!("https://127.0.0.1:{tls_port}/");
    let output = tokio::task::spawn_blocking(move || {
        Command::new("curl")
            .args([
                "-sS",
                "-k",
                "--max-time",
                "10",
                "--noproxy",
                "",
                "--socks5-hostname",
                &socks,
                &url,
            ])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let body = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && body.contains("s_server"),
        "curl via slice failed: status={:?} stderr={} stdout={}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        body
    );
}

// ---------------------------------------------------------------------------
// Client-side routing tests
// ---------------------------------------------------------------------------

use slice_proxy::routing::{
    OutboundConfig, OutboundKind, PortSpec, Protocol, RouteConfig, RoutingTable,
};
use slice_proxy::socks::{encode_target, parse_target};
use std::sync::{Arc, Mutex};

async fn spawn_slice_server_allow(
    master_hex: &str,
    users: &[&str],
    udp: bool,
    allow_non_global: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cfg = ServerConfig {
        listen: addr.clone(),
        users: server_users(master_hex, users),
        padding: true,
        udp,
        test_allow_non_global: allow_non_global,
    };
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle_server(stream, &cfg).await;
            });
        }
    });
    (addr, handle)
}

fn test_client_cfg(
    server: &str,
    udp: bool,
    routing: RoutingTable,
    allow_non_global: bool,
) -> ClientConfig {
    ClientConfig {
        listen: "127.0.0.1:0".to_string(),
        server: server.to_string(),
        user: "alice".to_string(),
        psk: user_psk(MASTER_HEX, "alice"),
        padding: true,
        udp,
        routing,
        decoy_sni: "www.example.com".to_string(),
        test_allow_non_global: allow_non_global,
    }
}

async fn spawn_custom_client_dns(
    cfg: ClientConfig,
    dns_port: u16,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mut cfg = cfg;
    cfg.listen = addr.clone();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle_client_with_dns_port(stream, &cfg, dns_port).await;
            });
        }
    });
    (addr, handle)
}

async fn read_target_after_atyp(s: &mut TcpStream, atyp: u8) -> std::io::Result<Target> {
    let mut b = vec![atyp];
    match atyp {
        1 => {
            let mut x = [0u8; 6];
            s.read_exact(&mut x).await?;
            b.extend_from_slice(&x);
        }
        4 => {
            let mut x = [0u8; 18];
            s.read_exact(&mut x).await?;
            b.extend_from_slice(&x);
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            b.push(l[0]);
            let mut x = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut x).await?;
            b.extend_from_slice(&x);
        }
        _ => return Err(std::io::Error::new(std::io::ErrorKind::Other, "bad atyp")),
    }
    parse_target(&b)
        .map(|(t, _)| t)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
}

/// Minimal no-auth SOCKS5 TCP CONNECT upstream that records requested targets.
async fn spawn_fake_socks5_tcp_upstream(
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    let handle = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen_task.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 2];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let mut m = vec![0u8; g[1] as usize];
                if s.read_exact(&mut m).await.is_err() {
                    return;
                }
                if s.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let target = match read_target_after_atyp(&mut s, hdr[3]).await {
                    Ok(t) => t,
                    Err(_) => return,
                };
                seen.lock().unwrap().push(target.connect_string());
                if hdr[1] != 1 {
                    let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                }
                match TcpStream::connect(target.connect_string()).await {
                    Ok(mut up) => {
                        if s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                    }
                    Err(_) => {
                        let _ = s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    }
                }
            });
        }
    });
    (addr, seen, handle)
}

/// Minimal no-auth SOCKS5 TCP control + UDP ASSOCIATE upstream that forwards
/// datagrams to their parsed target and records target strings.
async fn spawn_fake_socks5_udp_upstream(
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_task = seen.clone();
    let handle = tokio::spawn(async move {
        while let Ok((mut ctrl, _)) = listener.accept().await {
            let seen = seen_task.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 2];
                if ctrl.read_exact(&mut g).await.is_err() {
                    return;
                }
                let mut m = vec![0u8; g[1] as usize];
                if ctrl.read_exact(&mut m).await.is_err() {
                    return;
                }
                if ctrl.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut hdr = [0u8; 4];
                if ctrl.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                if hdr[1] != 3 {
                    let _ = ctrl.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                }
                if read_target_after_atyp(&mut ctrl, hdr[3]).await.is_err() {
                    return;
                }
                let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let relay_addr = relay.local_addr().unwrap();
                let mut reply = vec![5u8, 0, 0];
                encode_target(&Target::Ip(relay_addr), &mut reply).unwrap();
                if ctrl.write_all(&reply).await.is_err() {
                    return;
                }
                let fwd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut cbuf = vec![0u8; 65_535];
                let mut fbuf = vec![0u8; 65_535];
                let mut client: Option<SocketAddr> = None;
                let mut ctrl_buf = [0u8; 1];
                loop {
                    tokio::select! {
                        r = ctrl.read(&mut ctrl_buf) => {
                            match r {
                                Ok(0) | Err(_) => return,
                                _ => {}
                            }
                        }
                        r = relay.recv_from(&mut cbuf) => {
                            let Ok((n, src)) = r else { return; };
                            let Ok(d) = parse_udp_datagram(&cbuf[..n]) else { continue; };
                            seen.lock().unwrap().push(d.target.connect_string());
                            client = Some(src);
                            let dest = match &d.target {
                                Target::Ip(sa) => *sa,
                                Target::Domain(dom, port) => {
                                    match tokio::net::lookup_host((dom.as_str(), *port)).await {
                                        Ok(mut it) => match it.next() {
                                            Some(a) => a,
                                            None => continue,
                                        },
                                        Err(_) => continue,
                                    }
                                }
                            };
                            let _ = fwd.send_to(d.payload, dest).await;
                        }
                        r = fwd.recv_from(&mut fbuf) => {
                            let Ok((n, src)) = r else { return; };
                            let Some(cli) = client else { continue; };
                            let Ok(pkt) = encode_udp_datagram(&Target::Ip(src), &fbuf[..n]) else { continue; };
                            let _ = relay.send_to(&pkt, cli).await;
                        }
                    }
                }
            });
        }
    });
    (addr, seen, handle)
}

#[tokio::test]
async fn tcp_routing_direct_block_and_socks5() {
    let (echo_host, echo_port) = spawn_echo_server().await;
    let _ = echo_host;
    let (upstream, seen, upstream_task) = spawn_fake_socks5_tcp_upstream().await;

    let routing = RoutingTable::build(
        Some("block"),
        &[
            RouteConfig {
                outbound: "direct".to_string(),
                protocol: Protocol::Tcp,
                domains: vec![],
                ips: vec!["127.0.0.1/32".to_string()],
                ports: vec![PortSpec::Int(echo_port)],
            },
            RouteConfig {
                outbound: "up".to_string(),
                protocol: Protocol::Tcp,
                domains: vec!["localhost".to_string()],
                ips: vec![],
                ports: vec![PortSpec::Int(echo_port)],
            },
            RouteConfig {
                outbound: "block".to_string(),
                protocol: Protocol::Both,
                domains: vec![".blocked.test".to_string()],
                ips: vec![],
                ports: vec![],
            },
        ],
        &[OutboundConfig {
            name: "up".to_string(),
            kind: OutboundKind::Socks5,
            server: upstream,
        }],
    )
    .unwrap();
    // Unreachable proxy address: any accidental proxy use would fail.
    let cfg = test_client_cfg("127.0.0.1:1", true, routing, true);
    let (socks, _ch) = spawn_custom_client_dns(cfg, 53).await;

    // Direct route works without any slice server.
    let mut s = socks_connect(&socks, "127.0.0.1", echo_port).await.unwrap();
    s.write_all(b"direct-path").await.unwrap();
    assert_eq!(read_exact_to(&mut s, 11).await, b"direct-path");

    // Named SOCKS5 outbound forwards the domain target unchanged.
    let mut s = socks_connect(&socks, "localhost", echo_port).await.unwrap();
    s.write_all(b"upstream-path").await.unwrap();
    assert_eq!(read_exact_to(&mut s, 13).await, b"upstream-path");
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[format!("localhost:{echo_port}")]
    );

    // Block route and default block both fail with SOCKS reply 2.
    for host in ["www.blocked.test", "blocked.test", "1.1.1.1"] {
        let err = socks_connect(&socks, host, 80).await.unwrap_err();
        assert!(err.to_string().contains("code 2"), "{host}: {err}");
    }
    upstream_task.abort();
}

#[tokio::test]
async fn udp_route_direct_stable_source_and_source_filter() {
    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let routing = RoutingTable::build(Some("direct"), &[], &[]).unwrap();
    let cfg = test_client_cfg("127.0.0.1:1", true, routing, true);
    let (socks, _ch) = spawn_custom_client_dns(cfg, 53).await;

    let (_control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 65_535];
    let target = Target::Ip(echo_addr);
    let mut ports = Vec::new();
    for msg in [b"one".as_slice(), b"two".as_slice()] {
        let pkt = encode_udp_datagram(&target, msg).unwrap();
        udp.send_to(&pkt, relay_addr).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
            .await
            .expect("direct UDP response timed out")
            .unwrap();
        assert_eq!(from, relay_addr);
        let reply = parse_udp_datagram(&buf[..n]).unwrap();
        assert_eq!(reply.target, target);
        assert_eq!(&reply.payload[2..], msg);
        ports.push(u16::from_be_bytes([reply.payload[0], reply.payload[1]]));
    }
    // Same per-association direct socket => stable source port.
    assert_eq!(ports[0], ports[1]);

    // A datagram from an address never contacted must not be relayed back.
    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ports[0]);
    rogue.send_to(b"unsolicited", direct_addr).await.unwrap();
    let res = tokio::time::timeout(Duration::from_millis(250), udp.recv_from(&mut buf)).await;
    assert!(
        res.is_err(),
        "unexpected datagram leaked from uncontacted source"
    );
    echo_task.abort();
}

#[tokio::test]
async fn udp_route_socks5_upstream_roundtrip() {
    let (echo_addr, echo_task) = spawn_udp_echo_server().await;
    let (upstream, seen, upstream_task) = spawn_fake_socks5_udp_upstream().await;
    let routing = RoutingTable::build(
        Some("up"),
        &[],
        &[OutboundConfig {
            name: "up".to_string(),
            kind: OutboundKind::Socks5,
            server: upstream,
        }],
    )
    .unwrap();
    let cfg = test_client_cfg("127.0.0.1:1", true, routing, true);
    let (socks, _ch) = spawn_custom_client_dns(cfg, 53).await;

    let (_control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 65_535];
    let target = Target::Ip(echo_addr);
    let pkt = encode_udp_datagram(&target, b"via-upstream").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("socks5 UDP response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, target);
    assert_eq!(&reply.payload[2..], b"via-upstream");
    assert_eq!(seen.lock().unwrap().as_slice(), &[echo_addr.to_string()]);
    upstream_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn dns_port_can_route_direct_with_general_udp_disabled() {
    // Fake plain-UDP DNS resolver (no TCP length prefix).
    let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_sock.local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, src)) = dns_sock.recv_from(&mut buf).await else {
                return;
            };
            let _ = dns_sock.send_to(&dns_response(&buf[..n]), src).await;
        }
    });

    let routing = RoutingTable::build(
        Some("proxy"),
        &[RouteConfig {
            outbound: "direct".to_string(),
            protocol: Protocol::Udp,
            domains: vec![],
            ips: vec![],
            ports: vec![PortSpec::Int(dns_addr.port())],
        }],
        &[],
    )
    .unwrap();
    let cfg = test_client_cfg("127.0.0.1:1", false, routing, true);
    let (socks, _ch) = spawn_custom_client_dns(cfg, dns_addr.port()).await;

    let (_control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 65_535];
    let query = dns_query(0x4242, "direct.dns");
    let target = Target::Ip(dns_addr);
    let pkt = encode_udp_datagram(&target, &query).unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
        .await
        .expect("direct DNS response timed out")
        .unwrap();
    let reply = parse_udp_datagram(&buf[..n]).unwrap();
    assert_eq!(reply.target, target);
    assert_eq!(reply.payload, dns_response(&query));

    // Blocking port 53 drops silently: no synthesized SERVFAIL.
    let block_routing = RoutingTable::build(
        Some("proxy"),
        &[RouteConfig {
            outbound: "block".to_string(),
            protocol: Protocol::Udp,
            domains: vec![],
            ips: vec![],
            ports: vec![PortSpec::Int(dns_addr.port())],
        }],
        &[],
    )
    .unwrap();
    let cfg = test_client_cfg("127.0.0.1:1", true, block_routing, true);
    let (socks, _ch2) = spawn_custom_client_dns(cfg, dns_addr.port()).await;
    let (_control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    let udp2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp2.send_to(&pkt, relay_addr).await.unwrap();
    let res = tokio::time::timeout(Duration::from_millis(300), udp2.recv_from(&mut buf)).await;
    assert!(res.is_err(), "blocked DNS must not receive a response");
    dns_task.abort();
}

#[tokio::test]
async fn non_global_guards_on_client_and_server() {
    let (echo_host, echo_port) = spawn_echo_server().await;
    let _ = echo_host;

    // Client proxy rejects a literal non-global IP before dialing the server.
    let routing = RoutingTable::build(None, &[], &[]).unwrap();
    let cfg = test_client_cfg("127.0.0.1:1", true, routing.clone(), false);
    let (socks, _ch) = spawn_custom_client_dns(cfg, 53).await;
    let err = socks_connect(&socks, "127.0.0.1", echo_port)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("code 2"), "{err}");

    // Client named SOCKS5 outbound rejects a literal non-global IP too.
    let up_routing = RoutingTable::build(
        Some("up"),
        &[],
        &[OutboundConfig {
            name: "up".to_string(),
            kind: OutboundKind::Socks5,
            server: "127.0.0.1:1".to_string(),
        }],
    )
    .unwrap();
    let up_cfg = test_client_cfg("127.0.0.1:1", true, up_routing, false);
    let (up_socks, _ch) = spawn_custom_client_dns(up_cfg, 53).await;
    let err = socks_connect(&up_socks, "127.0.0.1", echo_port)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("code 2"), "{err}");

    // Server backstop: client permits local targets, server refuses them.
    let (server, _sh) = spawn_slice_server_allow(MASTER_HEX, &["alice"], true, false).await;
    let (socks, _ch2) = spawn_slice_client_with_dns_port(&server, "alice", MASTER_HEX, 53).await;
    let mut s = socks_connect(&socks, "127.0.0.1", echo_port).await.unwrap();
    let _ = s.write_all(b"ping").await;
    let mut b = [0u8; 4];
    match tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
        Ok(Ok(n)) => panic!("server relayed {n} bytes to a non-global target"),
    }

    // Server UDP backstop drops datagrams to literal non-global targets.
    let (echo_addr_udp, echo_task) = spawn_udp_echo_server().await;
    let (server, _sh2) = spawn_slice_server_allow(MASTER_HEX, &["alice"], true, false).await;
    let (socks, _ch3) = spawn_slice_client_with_dns_port(&server, "alice", MASTER_HEX, 53).await;
    let (_control, relay_addr) = socks_udp_associate(&socks).await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pkt = encode_udp_datagram(&Target::Ip(echo_addr_udp), b"blocked").unwrap();
    udp.send_to(&pkt, relay_addr).await.unwrap();
    let mut buf = [0u8; 1024];
    let res = tokio::time::timeout(Duration::from_millis(300), udp.recv_from(&mut buf)).await;
    assert!(res.is_err(), "server relayed UDP to a non-global target");
    echo_task.abort();
}
