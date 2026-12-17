use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use slice_proxy::config::{ClientConfig, ServerConfig};
use slice_proxy::relay::{handle_client, handle_server};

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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let cfg = ServerConfig {
        listen: addr.clone(),
        master_secret: master_hex.to_string(),
        users: users.iter().map(|s| s.to_string()).collect(),
        padding: true,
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
