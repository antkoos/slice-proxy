use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use slice_proxy::config::{ClientConfig, ServerConfig};
use slice_proxy::frame::Target;
use slice_proxy::relay::{handle_client, handle_client_with_dns_port, handle_server};
use slice_proxy::socks::{encode_udp_datagram, parse_udp_datagram};

const MASTER_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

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
        master_secret: master_hex.to_string(),
        users: users.iter().map(|s| s.to_string()).collect(),
        padding: true,
        udp,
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cfg = ClientConfig {
        listen: addr.clone(),
        server: proxy.to_string(),
        user: user.to_string(),
        master_secret: master_hex.to_string(),
        padding: true,
        udp: true,
        decoy_sni: "www.example.com".to_string(),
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
        master_secret: master_hex.to_string(),
        padding: true,
        udp,
        decoy_sni: "www.example.com".to_string(),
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
    let mut req = vec![5u8, 1, 0, 3];
    req.push(host.len() as u8);
    req.extend_from_slice(host.as_bytes());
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
