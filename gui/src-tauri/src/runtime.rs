use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use slice_proxy::config::load_config;
use slice_proxy::relay::run_client_with_shutdown;
use slice_proxy::routing::RoutingTable;
use tokio::sync::oneshot;

use crate::config_api::validate_ping_domain;

const MAX_LOG_LINES: usize = 400;
const PING_RESOLVER: [u8; 4] = [1, 1, 1, 1];

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeStatus {
    pub running: bool,
    pub mode: Option<String>,
    pub listen: Option<String>,
    pub started_at: Option<u64>,
    pub error: Option<String>,
    pub logs: Vec<String>,
}

#[derive(Default)]
struct Inner {
    generation: u64,
    shutdown: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
    mode: Option<String>,
    listen: Option<String>,
    started_at: Option<u64>,
    last_error: Option<String>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Embedded slice runtime owned by the GUI process.
#[derive(Default)]
pub struct Runtime {
    inner: Mutex<Inner>,
    logs: Mutex<VecDeque<String>>,
}

impl Runtime {
    pub fn push_log(&self, line: &str) {
        if let Ok(mut logs) = self.logs.lock() {
            logs.push_back(line.to_string());
            while logs.len() > MAX_LOG_LINES {
                logs.pop_front();
            }
        }
    }

    pub fn status(&self) -> RuntimeStatus {
        let inner = self.inner.lock().unwrap();
        let running = inner.join.as_ref().is_some_and(|h| !h.is_finished());
        let logs = self
            .logs
            .lock()
            .map(|lines| lines.iter().cloned().collect())
            .unwrap_or_default();
        RuntimeStatus {
            running,
            mode: inner.mode.clone(),
            listen: inner.listen.clone(),
            started_at: inner.started_at,
            error: if running {
                None
            } else {
                inner.last_error.clone()
            },
            logs,
        }
    }

    /// Read the client config from disk, validate it and run it on a dedicated thread.
    pub fn start(self: &Arc<Self>, path: &str) -> Result<RuntimeStatus, String> {
        let resolved = path.trim();
        if resolved.is_empty() {
            return Err("Server file path is empty.".to_string());
        }

        let mut inner = self.inner.lock().unwrap();
        if inner.join.as_ref().is_some_and(|h| !h.is_finished()) {
            return Err("Already connected. Disconnect first.".to_string());
        }
        if let Some(handle) = inner.join.take() {
            let _ = handle.join();
        }
        inner.shutdown = None;
        inner.last_error = None;
        inner.mode = None;
        inner.listen = None;
        inner.started_at = None;
        drop(inner);

        let raw = load_config(Path::new(resolved)).map_err(|e| format!("{e:#}"))?;
        if matches!(raw.mode, Some(slice_proxy::config::Mode::Server))
            || (raw.mode.is_none()
                && !raw.users.is_empty()
                && raw.server.is_none()
                && raw.user.is_none())
        {
            return Err(
                "This file is a server profile. The app only connects as a client.".to_string(),
            );
        }
        let client = raw.client_config().map_err(|e| format!("{e:#}"))?;
        let listen = client.listen.clone();
        let mode_name = "client".to_string();

        let generation = {
            let mut inner = self.inner.lock().unwrap();
            inner.generation = inner.generation.wrapping_add(1);
            let generation = inner.generation;
            inner.mode = Some(mode_name.clone());
            inner.listen = Some(listen.clone());
            inner.started_at = Some(now_secs());
            generation
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let runtime = self.clone();
        self.push_log(&format!("[gui] connecting with {resolved}"));

        let handle = thread::Builder::new()
            .name("slice-client".to_string())
            .spawn(move || {
                let fatal = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(async move {
                        let shutdown = async {
                            let _ = shutdown_rx.await;
                        };
                        run_client_with_shutdown(client, shutdown)
                            .await
                            .err()
                            .map(|e| format!("{e:#}"))
                    }),
                    Err(e) => Some(format!("failed to start async runtime: {e}")),
                };
                if let Some(err) = &fatal {
                    runtime.push_log(&format!("[fatal] {err}"));
                }
                let mut inner = runtime.inner.lock().unwrap();
                if inner.generation == generation {
                    inner.shutdown = None;
                    if let Some(err) = fatal {
                        inner.last_error = Some(err);
                    }
                }
            })
            .map_err(|e| format!("spawn runtime thread: {e}"))?;

        {
            let mut inner = self.inner.lock().unwrap();
            inner.shutdown = Some(shutdown_tx);
            inner.join = Some(handle);
        }
        Ok(self.status())
    }

    /// Signal shutdown and wait for the runtime thread to finish.
    pub fn stop(&self) -> Result<RuntimeStatus, String> {
        let (sender, handle) = {
            let mut inner = self.inner.lock().unwrap();
            (inner.shutdown.take(), inner.join.take())
        };
        if let Some(tx) = sender {
            let _ = tx.send(());
        }
        if let Some(handle) = handle {
            handle
                .join()
                .map_err(|_| "runtime thread panicked".to_string())?;
        }
        self.push_log("[gui] disconnected");
        {
            let mut inner = self.inner.lock().unwrap();
            inner.shutdown = None;
            inner.mode = None;
            inner.listen = None;
            inner.started_at = None;
        }
        Ok(self.status())
    }
}

static GLOBAL_RUNTIME: OnceLock<Arc<Runtime>> = OnceLock::new();

/// Remember the embedded runtime so the Android VPN service can stop the client
/// when the VPN is revoked or disconnected outside the app's own stop command.
#[cfg(target_os = "android")]
pub fn set_global_runtime(runtime: Arc<Runtime>) {
    let _ = GLOBAL_RUNTIME.set(runtime);
}

#[cfg(target_os = "android")]
pub fn stop_global_runtime() {
    if let Some(runtime) = GLOBAL_RUNTIME.get() {
        let runtime = runtime.clone();
        let _ = thread::Builder::new()
            .name("slice-vpn-stop".to_string())
            .spawn(move || {
                let _ = runtime.stop();
            });
    }
}

static PING_LOCK: Mutex<()> = Mutex::new(());

/// Brief in-process slice client on an ephemeral localhost port, used to test a
/// server by resolving `domain` through the tunnel. Returns latency in ms.
pub fn ping_server(path: &Path, domain: &str) -> Result<u64, String> {
    let domain = validate_ping_domain(domain)?;
    let _guard = PING_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let raw = load_config(path).map_err(|e| format!("{e:#}"))?;
    let mut cfg = raw.client_config().map_err(|e| format!("{e:#}"))?;
    // Ping the server itself, regardless of the saved routing rules.
    cfg.routing = RoutingTable::build(None, &[], &[]).map_err(|e| format!("{e:#}"))?;
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind probe: {e}"))?;
        listener
            .local_addr()
            .map_err(|e| format!("bind probe: {e}"))?
            .port()
    };
    cfg.listen = format!("127.0.0.1:{port}");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let handle = thread::Builder::new()
        .name("slice-ping".to_string())
        .spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                let _ = rt.block_on(async move {
                    let shutdown = async {
                        let _ = shutdown_rx.await;
                    };
                    run_client_with_shutdown(cfg, shutdown).await
                });
            }
        })
        .map_err(|e| format!("spawn ping client: {e}"))?;

    let result = query_through_socks(port, &domain);
    let _ = shutdown_tx.send(());
    let _ = handle.join();
    result
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
    stream
        .read_exact(buf)
        .map_err(|e| format!("read from tunnel: {e}"))
}

fn query_through_socks(port: u16, domain: &str) -> Result<u64, String> {
    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_millis(1800);
    let mut stream = loop {
        match TcpStream::connect(&addr) {
            Ok(stream) => break stream,
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(format!("local proxy did not start: {e}"));
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .map_err(|e| format!("set timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(4)))
        .map_err(|e| format!("set timeout: {e}"))?;

    // SOCKS5 greeting: no authentication.
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS greeting: {e}"))?;
    let mut reply = [0u8; 2];
    read_exact(&mut stream, &mut reply)?;
    if reply != [0x05, 0x00] {
        return Err("SOCKS greeting rejected".to_string());
    }

    // CONNECT to the resolver on port 53 through the slice tunnel.
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&PING_RESOLVER);
    request.extend_from_slice(&53u16.to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|e| format!("SOCKS connect: {e}"))?;
    let mut head = [0u8; 4];
    read_exact(&mut stream, &mut head)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("SOCKS connect failed (code {})", head[1]));
    }
    let extra = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            read_exact(&mut stream, &mut len)?;
            len[0] as usize + 2
        }
        _ => return Err("SOCKS reply uses an unknown address type".to_string()),
    };
    let mut skip = vec![0u8; extra];
    read_exact(&mut stream, &mut skip)?;

    // DNS-over-TCP query for the configured domain.
    let query = build_dns_query(domain)?;
    let started = Instant::now();
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(&query);
    stream
        .write_all(&framed)
        .map_err(|e| format!("send DNS query: {e}"))?;

    let mut len_buf = [0u8; 2];
    read_exact(&mut stream, &mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=65535).contains(&len) {
        return Err("short DNS response".to_string());
    }
    let mut response = vec![0u8; len];
    read_exact(&mut stream, &mut response)?;
    let elapsed = started.elapsed().as_millis() as u64;
    let rcode = response[3] & 0x0f;
    if rcode != 0 {
        return Err(format!("DNS lookup failed (code {rcode})"));
    }
    Ok(elapsed)
}

fn build_dns_query(domain: &str) -> Result<Vec<u8>, String> {
    let id = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        & 0xffff) as u16;
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    msg.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("{domain:?} is not a valid domain name."));
        }
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&[0x00, 0x01]); // QTYPE A
    msg.extend_from_slice(&[0x00, 0x01]); // QCLASS IN
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_config(name: &str, content: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("slice-gui-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn starts_and_stops_client() {
        let path = temp_config(
            "client",
            r#"
mode = "client"
listen = "127.0.0.1:0"
psk = "0000000000000000000000000000000000000000000000000000000000000000"
server = "127.0.0.1:9"
user = "alice"
"#,
        );
        let runtime = Arc::new(Runtime::default());
        let status = runtime.start(path.to_str().unwrap()).unwrap();
        assert!(status.running);
        assert_eq!(status.mode.as_deref(), Some("client"));
        assert_eq!(status.listen.as_deref(), Some("127.0.0.1:0"));
        std::thread::sleep(std::time::Duration::from_millis(80));
        let status = runtime.status();
        assert!(status.running, "unexpected error: {:?}", status.error);
        // Starting again while running must be rejected.
        assert!(runtime.start(path.to_str().unwrap()).is_err());
        let stopped = runtime.stop().unwrap();
        assert!(!stopped.running);
        assert_eq!(stopped.listen, None);
    }

    #[test]
    fn reports_bind_failure_and_can_restart() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let content = format!(
            r#"
mode = "client"
listen = "{addr}"
psk = "{}"
server = "127.0.0.1:9"
user = "alice"
"#,
            "11".repeat(32)
        );
        let path = temp_config("bindfail", &content);
        let runtime = Arc::new(Runtime::default());
        runtime.start(path.to_str().unwrap()).unwrap();
        let mut status = runtime.status();
        for _ in 0..300 {
            status = runtime.status();
            if !status.running && status.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!status.running);
        assert!(status.error.is_some(), "bind failure was not reported");
        assert!(status.error.as_deref().unwrap_or("").contains("bind"));
        runtime.stop().unwrap();

        drop(listener);
        let status = runtime.start(path.to_str().unwrap()).unwrap();
        assert!(status.running);
        assert_eq!(status.mode.as_deref(), Some("client"));
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(runtime.status().running);
        let stopped = runtime.stop().unwrap();
        assert!(!stopped.running);
    }

    #[test]
    fn rejects_invalid_and_server_configs() {
        let path = temp_config(
            "invalid",
            "mode = \"client\"\nlisten = \"127.0.0.1:0\"\npsk = \"zz\"\n",
        );
        let runtime = Arc::new(Runtime::default());
        let err = runtime.start(path.to_str().unwrap()).unwrap_err();
        assert!(!err.is_empty());
        assert!(!runtime.status().running);

        let server = temp_config(
            "server",
            &format!(
                "mode = \"server\"\nlisten = \"127.0.0.1:0\"\n[[users]]\nname = \"a\"\npsk = \"{}\"\n",
                "22".repeat(32)
            ),
        );
        let err = runtime.start(server.to_str().unwrap()).unwrap_err();
        assert!(err.contains("server profile"), "{err}");
    }

    #[test]
    fn ping_rejects_bad_domain() {
        let err = ping_server(Path::new("unused"), "bad domain").unwrap_err();
        assert!(err.contains("domain"), "{err}");
    }
}
