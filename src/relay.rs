use anyhow::{anyhow, bail, Context, Result};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;

use crate::config::{
    decode_master, derive_identity, derive_psk, server_psk_resolver, ClientConfig, ServerConfig,
};
use crate::dns::{encode_tcp_message, parse_tcp_message, servfail};
use crate::frame::{
    read_frame, write_data_frames, write_frame, Request, Target, FRAME_DATA, FRAME_REQUEST,
    FRAME_SPLICE, FRAME_STATUS,
};
use crate::socks::{
    encode_udp_datagram, parse_udp_datagram, socks5_handshake, socks5_reply, socks5_reply_addr,
    SocksCommand,
};
use crate::tls::{client_handshake, server_handshake, TlsReader, TlsWriter};

const DNS_PORT: u16 = 53;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UDP_PAYLOAD: usize = 65_507;

#[derive(Clone)]
struct ClientAuth {
    identity: Vec<u8>,
    psk: [u8; 32],
}

fn trace(msg: &str) {
    if std::env::var_os("SLICE_TRACE").is_some() {
        eprintln!("[trace] {msg}");
    }
}

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("bind {}", cfg.listen))?;
    eprintln!("slice server listening on {}", cfg.listen);
    let cfg = Arc::new(cfg);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_server(stream, &cfg).await {
                                eprintln!("server connection {peer} ended: {e:#}");
                            }
                        });
                    }
                    Err(e) => eprintln!("accept error: {e}"),
                }
            }
        }
    }
    Ok(())
}

pub async fn run_client(cfg: ClientConfig) -> Result<()> {
    let listener = TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("bind {}", cfg.listen))?;
    eprintln!("slice SOCKS5 listening on {}", cfg.listen);
    let cfg = Arc::new(cfg);
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let cfg = cfg.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, &cfg).await {
                                eprintln!("client connection {peer} ended: {e:#}");
                            }
                        });
                    }
                    Err(e) => eprintln!("accept error: {e}"),
                }
            }
        }
    }
    Ok(())
}

pub async fn handle_client(local: TcpStream, cfg: &ClientConfig) -> Result<()> {
    handle_client_with_dns_port(local, cfg, DNS_PORT).await
}

/// Test hook: same as `handle_client`, with a configurable DNS destination
/// port so an unprivileged test can run a fake DNS-over-TCP server on localhost.
/// Production always uses port 53.
#[doc(hidden)]
pub async fn handle_client_with_dns_port(
    mut local: TcpStream,
    cfg: &ClientConfig,
    dns_port: u16,
) -> Result<()> {
    let _ = local.set_nodelay(true);
    let command = socks5_handshake(&mut local).await?;
    let master = decode_master(&cfg.master_secret)?;
    let auth = ClientAuth {
        identity: derive_identity(&master, &cfg.user),
        psk: derive_psk(&master, &cfg.user),
    };
    match command {
        SocksCommand::Connect(target) => handle_connect(local, cfg, &auth, target).await,
        SocksCommand::UdpAssociate => handle_udp_associate(local, cfg, &auth, dns_port).await,
    }
}

async fn dial_tunnel(cfg: &ClientConfig, auth: &ClientAuth) -> Result<(TlsReader, TlsWriter)> {
    let proxy = TcpStream::connect(&cfg.server)
        .await
        .with_context(|| format!("connect proxy server {}", cfg.server))?;
    let _ = proxy.set_nodelay(true);
    let (pr, pw) = proxy.into_split();
    let (tls_r, mut tls_w) =
        client_handshake(pr, pw, &auth.identity, &auth.psk, &cfg.decoy_sni).await?;
    tls_w.set_padding(cfg.padding);
    Ok((tls_r, tls_w))
}

async fn request_tunnel(
    tls_r: &mut TlsReader,
    tls_w: &mut TlsWriter,
    target: &Target,
    splice_ok: bool,
) -> Result<()> {
    let req = Request {
        target: target.clone(),
        splice_ok,
    };
    write_frame(tls_w, FRAME_REQUEST, &req.encode()).await?;
    let status = read_frame(tls_r)
        .await?
        .ok_or_else(|| anyhow!("proxy closed before status"))?;
    if status.typ != FRAME_STATUS || status.payload.len() != 1 {
        bail!("bad status frame");
    }
    if status.payload[0] != 0 {
        bail!(
            "proxy failed to connect to target (code {})",
            status.payload[0]
        );
    }
    Ok(())
}

async fn handle_connect(
    mut local: TcpStream,
    cfg: &ClientConfig,
    auth: &ClientAuth,
    target: Target,
) -> Result<()> {
    let (mut tls_r, mut tls_w) = dial_tunnel(cfg, auth).await?;

    socks5_reply(&mut local, 0).await?;

    // Read the first bytes from the local app to decide if this is a TLS flow.
    let mut first = vec![0u8; 16384];
    let n = local
        .read(&mut first)
        .await
        .context("read first local bytes")?;
    if n == 0 {
        return Ok(());
    }
    first.truncate(n);
    while first.len() < 3 {
        let mut more = [0u8; 64];
        let k = local.read(&mut more).await?;
        if k == 0 {
            break;
        }
        first.extend_from_slice(&more[..k]);
    }
    let splice_ok =
        first.len() >= 3 && first[0] == 0x16 && first[1] == 0x03 && (1..=3).contains(&first[2]);

    request_tunnel(&mut tls_r, &mut tls_w, &target, splice_ok).await?;

    let (lr, lw) = local.into_split();
    tokio::try_join!(
        client_to_server(lr, tls_w, first, splice_ok),
        server_to_client(tls_r, lw)
    )?;
    Ok(())
}

async fn client_to_server(
    mut lr: OwnedReadHalf,
    mut tw: TlsWriter,
    first: Vec<u8>,
    eligible: bool,
) -> Result<()> {
    let mut pending = Some(first);
    let mut spliced = false;
    loop {
        let data = match pending.take() {
            Some(d) => d,
            None => {
                let mut b = vec![0u8; 16384];
                let n = lr.read(&mut b).await.context("read local")?;
                if n == 0 {
                    break;
                }
                b.truncate(n);
                b
            }
        };
        if !spliced && eligible && data.first() == Some(&0x17) {
            trace("client: C->S splice trigger (0x17), switching to raw");
            write_frame(&mut tw, FRAME_SPLICE, &[]).await?;
            tw.switch_raw();
            spliced = true;
            tw.write_chunk_raw(&data).await?;
        } else if spliced {
            tw.write_chunk_raw(&data).await?;
        } else {
            write_data_frames(&mut tw, &data).await?;
        }
    }
    if !spliced {
        tw.write_close_notify().await?;
    }
    tw.shutdown().await?;
    Ok(())
}

async fn server_to_client(mut tr: TlsReader, mut lw: OwnedWriteHalf) -> Result<()> {
    loop {
        if tr.is_raw() {
            match tr.read_raw_chunk().await? {
                Some(d) => lw.write_all(&d).await.context("write local raw")?,
                None => break,
            }
        } else {
            match read_frame(&mut tr).await? {
                None => break,
                Some(f) => match f.typ {
                    FRAME_DATA => lw.write_all(&f.payload).await.context("write local")?,
                    FRAME_SPLICE => {
                        if !f.payload.is_empty() {
                            bail!("SPLICE frame with payload");
                        }
                        trace("client: S->C spliced, reader switching to raw");
                        tr.switch_raw();
                    }
                    other => bail!("unexpected frame type {other} from server"),
                },
            }
        }
    }
    lw.shutdown().await.context("shutdown local write")?;
    Ok(())
}

async fn handle_udp_associate(
    mut local: TcpStream,
    cfg: &ClientConfig,
    auth: &ClientAuth,
    dns_port: u16,
) -> Result<()> {
    let local_addr = local.local_addr().context("SOCKS local address")?;
    let peer_ip = local.peer_addr().context("SOCKS peer address")?.ip();
    let bind_ip = local_addr.ip().to_canonical();
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .context("bind SOCKS UDP relay")?;
    let relay_addr = udp.local_addr().context("SOCKS UDP relay address")?;
    socks5_reply_addr(&mut local, 0, relay_addr).await?;
    trace(&format!(
        "client: UDP ASSOCIATE relay on {relay_addr} (DNS port {dns_port})"
    ));

    let udp = Arc::new(udp);
    let cfg = Arc::new(cfg.clone());
    let auth = Arc::new(auth.clone());
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut ctrl_buf = [0u8; 64];
    let mut buf = vec![0u8; 65_535];

    loop {
        tokio::select! {
            ctrl = local.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        trace(&format!("client: UDP control read error: {e}"));
                        break;
                    }
                }
            }
            recv = udp.recv_from(&mut buf) => {
                let (n, src) = match recv {
                    Ok(v) => v,
                    Err(e) => {
                        trace(&format!("client: UDP relay recv error: {e}"));
                        break;
                    }
                };
                if !same_ip(src.ip(), peer_ip) {
                    continue;
                }
                let datagram = match parse_udp_datagram(&buf[..n]) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                if target_port(&datagram.target) != dns_port {
                    // Only DNS is carried over the TCP tunnel. In particular
                    // UDP/443 (QUIC) is dropped so clients fall back to TCP.
                    continue;
                }
                let target = datagram.target.clone();
                let query = datagram.payload.to_vec();
                let udp = udp.clone();
                let cfg = cfg.clone();
                let auth = auth.clone();
                tasks.spawn(async move {
                    let result = tokio::time::timeout(
                        DNS_TIMEOUT,
                        dns_query_via_tunnel(&cfg, &auth, &target, &query),
                    )
                    .await;
                    let response = match result {
                        Ok(Ok(response)) => response,
                        Ok(Err(e)) => {
                            trace(&format!(
                                "client: DNS over TCP to {} failed: {e:#}",
                                target.connect_string()
                            ));
                            match servfail(&query) {
                                Some(r) => r,
                                None => return,
                            }
                        }
                        Err(_) => {
                            trace(&format!(
                                "client: DNS over TCP to {} timed out",
                                target.connect_string()
                            ));
                            match servfail(&query) {
                                Some(r) => r,
                                None => return,
                            }
                        }
                    };
                    let mut packet = match encode_udp_datagram(&target, &response) {
                        Ok(p) => p,
                        Err(e) => {
                            trace(&format!(
                                "client: failed to encode UDP DNS response: {e:#}"
                            ));
                            return;
                        }
                    };
                    if packet.len() > MAX_UDP_PAYLOAD {
                        let Some(sf) = servfail(&query) else {
                            return;
                        };
                        match encode_udp_datagram(&target, &sf) {
                            Ok(p) => packet = p,
                            Err(_) => return,
                        }
                    }
                    if let Err(e) = udp.send_to(&packet, src).await {
                        trace(&format!(
                            "client: failed to send UDP DNS response to {src}: {e}"
                        ));
                    }
                });
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(e)) = joined {
                    trace(&format!("client: UDP query task failed: {e}"));
                }
            }
        }
    }

    tasks.abort_all();
    trace("client: UDP ASSOCIATE closed");
    Ok(())
}

async fn dns_query_via_tunnel(
    cfg: &ClientConfig,
    auth: &ClientAuth,
    target: &Target,
    query: &[u8],
) -> Result<Vec<u8>> {
    let (mut tls_r, mut tls_w) = dial_tunnel(cfg, auth).await?;
    request_tunnel(&mut tls_r, &mut tls_w, target, false).await?;

    let framed = encode_tcp_message(query)?;
    write_data_frames(&mut tls_w, &framed).await?;
    // Half-close after the single query. The server forwards the FIN to the
    // resolver; the resolver answers and closes, and we read the response
    // until the tunnel's close_notify.
    tls_w.write_close_notify().await?;
    tls_w.shutdown().await?;

    let mut stream = Vec::new();
    loop {
        match read_frame(&mut tls_r).await? {
            None => break,
            Some(f) => match f.typ {
                FRAME_DATA => stream.extend_from_slice(&f.payload),
                FRAME_SPLICE => bail!("unexpected SPLICE frame during DNS-over-TCP query"),
                other => bail!("unexpected frame type {other} during DNS-over-TCP query"),
            },
        }
    }
    parse_tcp_message(&stream)
}

fn target_port(target: &Target) -> u16 {
    match target {
        Target::Ip(sa) => sa.port(),
        Target::Domain(_, port) => *port,
    }
}

fn same_ip(a: IpAddr, b: IpAddr) -> bool {
    a.to_canonical() == b.to_canonical()
}

pub async fn handle_server(stream: TcpStream, cfg: &ServerConfig) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let (sr, sw) = stream.into_split();
    let resolver = server_psk_resolver(cfg)?;
    let (mut tr, mut tw) = server_handshake(sr, sw, resolver).await?;
    tw.set_padding(cfg.padding);

    let req_frame = read_frame(&mut tr)
        .await?
        .ok_or_else(|| anyhow!("connection closed before request"))?;
    if req_frame.typ != FRAME_REQUEST {
        bail!("expected REQUEST frame, got {}", req_frame.typ);
    }
    let req = Request::parse(&req_frame.payload)?;

    let dest = req.target.connect_string();
    let target_stream = match TcpStream::connect(&dest).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect target {dest} failed: {e}");
            let _ = write_frame(&mut tw, FRAME_STATUS, &[1]).await;
            let _ = tw.write_close_notify().await;
            let _ = tw.shutdown().await;
            return Ok(());
        }
    };
    let _ = target_stream.set_nodelay(true);
    write_frame(&mut tw, FRAME_STATUS, &[0]).await?;

    let (target_r, target_w) = target_stream.into_split();
    tokio::try_join!(
        server_client_to_target(tr, target_w),
        target_to_server_client(target_r, tw, req.splice_ok)
    )?;
    Ok(())
}

async fn server_client_to_target(mut tr: TlsReader, mut target_w: OwnedWriteHalf) -> Result<()> {
    loop {
        if tr.is_raw() {
            match tr.read_raw_chunk().await? {
                Some(d) => target_w.write_all(&d).await.context("write target raw")?,
                None => break,
            }
        } else {
            match read_frame(&mut tr).await? {
                None => break,
                Some(f) => match f.typ {
                    FRAME_DATA => target_w
                        .write_all(&f.payload)
                        .await
                        .context("write target")?,
                    FRAME_SPLICE => {
                        if !f.payload.is_empty() {
                            bail!("SPLICE frame with payload");
                        }
                        trace("server: C->S spliced, reader switching to raw");
                        tr.switch_raw();
                    }
                    other => bail!("unexpected frame type {other} from client"),
                },
            }
        }
    }
    target_w.shutdown().await.context("shutdown target write")?;
    Ok(())
}

async fn target_to_server_client(
    mut target_r: OwnedReadHalf,
    mut tw: TlsWriter,
    eligible: bool,
) -> Result<()> {
    let mut spliced = false;
    loop {
        let mut buf = vec![0u8; 16384];
        let n = target_r.read(&mut buf).await.context("read target")?;
        if n == 0 {
            break;
        }
        buf.truncate(n);
        if !spliced && eligible && buf.first() == Some(&0x17) {
            trace("server: S->C splice trigger (0x17), switching to raw");
            write_frame(&mut tw, FRAME_SPLICE, &[]).await?;
            tw.switch_raw();
            spliced = true;
            tw.write_chunk_raw(&buf).await?;
        } else if spliced {
            tw.write_chunk_raw(&buf).await?;
        } else {
            write_data_frames(&mut tw, &buf).await?;
        }
    }
    if !spliced {
        tw.write_close_notify().await?;
    }
    tw.shutdown().await?;
    Ok(())
}
