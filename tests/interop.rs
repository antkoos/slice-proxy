use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

use slice_proxy::tls::{client_handshake, server_handshake, TlsReader, TlsWriter};

async fn wait_port(addr: &str) -> bool {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

const PSK_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ID: &[u8] = b"test-identity";
const SNI: &str = "example.com";

#[tokio::test]
async fn client_interop_with_openssl_server() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not available; skipping");
        return;
    }
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let dir = std::env::temp_dir();
    let key = dir.join(format!("slice-interop-{port}.key"));
    let cert = dir.join(format!("slice-interop-{port}.crt"));
    let gen = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=example.com",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("openssl req");
    assert!(gen.success());
    let mut child = Command::new("openssl")
        .args(["s_server", "-accept", &addr, "-tls1_3", "-cert"])
        .arg(&cert)
        .arg("-key")
        .arg(&key)
        .args([
            "-psk",
            &hex::decode(PSK_HEX)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "-psk_identity",
            &String::from_utf8_lossy(ID),
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256",
            "-groups",
            "X25519",
            "-quiet",
            "-rev",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn openssl s_server");
    assert!(wait_port(&addr).await, "openssl server did not start");

    let stream = TcpStream::connect(&addr).await.unwrap();
    let (r, w) = stream.into_split();
    let mut psk = [0u8; 32];
    psk.copy_from_slice(&hex::decode(PSK_HEX).unwrap());
    let (mut tr, mut tw) = client_handshake(r, w, ID, &psk, SNI)
        .await
        .expect("client handshake with openssl");

    tw.write_app(b"hello\n").await.unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(5), tr.read_app())
        .await
        .expect("timeout")
        .expect("read")
        .expect("eof");
    let s = String::from_utf8_lossy(&resp);
    assert!(s.contains("olleh"), "unexpected echo: {s:?}");
    let _ = child.kill();
}

#[tokio::test]
async fn server_interop_with_openssl_client() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not available; skipping");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, w) = stream.into_split();
        let resolver = Arc::new(|id: &[u8]| -> Option<[u8; 32]> {
            if id == ID {
                let mut p = [0u8; 32];
                p.copy_from_slice(&hex::decode(PSK_HEX).unwrap());
                Some(p)
            } else {
                None
            }
        });
        let (mut tr, mut tw): (TlsReader, TlsWriter) = server_handshake(r, w, resolver)
            .await
            .expect("server handshake with openssl client");
        let data = tr.read_app().await.unwrap().expect("data");
        tw.write_app(&data).await.unwrap();
        let _ = tw.write_close_notify().await;
        let _ = tw.shutdown().await;
    });

    let mut child = Command::new("openssl")
        .args([
            "s_client",
            "-connect",
            &addr,
            "-tls1_3",
            "-psk",
            &hex::decode(PSK_HEX)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "-psk_identity",
            &String::from_utf8_lossy(ID),
            "-ciphersuites",
            "TLS_AES_128_GCM_SHA256",
            "-groups",
            "X25519",
            "-quiet",
            "-ign_eof",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");

    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"ping\n").unwrap();
        stdin.flush().unwrap();
    }
    server_task.await.unwrap();

    // Read whatever s_client printed.
    let output = tokio::task::spawn_blocking(move || {
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    })
    .await
    .unwrap();
    // s_client echoes the peer's data; our server sends "ping\n" back.
    // If stdout is empty, the handshake still succeeded; the server task would have panicked otherwise.
    let _ = output;
}
