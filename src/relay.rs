use anyhow::{anyhow, bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::config::{
    decode_master, derive_identity, derive_psk, server_psk_resolver, ClientConfig, ServerConfig,
};
use crate::dns::{encode_tcp_message, parse_tcp_message, servfail};
use crate::frame::{
    encode_udp_payload, parse_udp_payload, read_frame, write_data_frames, write_frame, Request,
    Target, FRAME_DATA, FRAME_REQUEST, FRAME_SPLICE, FRAME_STATUS, FRAME_UDP_ASSOCIATE,
    FRAME_UDP_DATA, MAX_UDP_FRAME_PAYLOAD,
};
use crate::socks::{
    encode_udp_datagram, parse_udp_datagram, socks5_handshake, socks5_reply, socks5_reply_addr,
    SocksCommand,
};
use crate::tls::{client_handshake, server_handshake, TlsReader, TlsWriter};

const DNS_PORT: u16 = 53;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UDP_PAYLOAD: usize = 65_507;
const UDP_QUEUE: usize = 256;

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
    let mut client_udp: Option<SocketAddr> = None;

    // General UDP is carried over one lazy, persistent tunnel per association.
    // DNS/53 continues to use a fresh DNS-over-TCP tunnel per query.
    let mut udp_enabled = cfg.udp;
    let mut udp_out: Option<mpsc::Sender<(Target, Vec<u8>)>> = None;
    let mut udp_in: Option<mpsc::Receiver<(Target, Vec<u8>)>> = None;
    let mut udp_task: Option<tokio::task::JoinHandle<()>> = None;
    if udp_enabled {
        let (tx, rx, task) = spawn_udp_tunnel(&cfg, &auth);
        udp_out = Some(tx);
        udp_in = Some(rx);
        udp_task = Some(task);
    }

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
                client_udp = Some(src);
                let target = datagram.target.clone();
                let payload = datagram.payload.to_vec();
                if target_port(&target) == dns_port {
                    let udp = udp.clone();
                    let cfg = cfg.clone();
                    let auth = auth.clone();
                    tasks.spawn(async move {
                        let result = tokio::time::timeout(
                            DNS_TIMEOUT,
                            dns_query_via_tunnel(&cfg, &auth, &target, &payload),
                        )
                        .await;
                        let response = match result {
                            Ok(Ok(response)) => response,
                            Ok(Err(e)) => {
                                trace(&format!(
                                    "client: DNS over TCP to {} failed: {e:#}",
                                    target.connect_string()
                                ));
                                match servfail(&payload) {
                                    Some(r) => r,
                                    None => return,
                                }
                            }
                            Err(_) => {
                                trace(&format!(
                                    "client: DNS over TCP to {} timed out",
                                    target.connect_string()
                                ));
                                match servfail(&payload) {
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
                            let Some(sf) = servfail(&payload) else {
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
                } else if udp_enabled {
                    if let Some(tx) = udp_out.as_ref() {
                        match tx.try_send((target, payload)) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                trace("client: UDP tunnel queue full, dropping datagram");
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                trace("client: UDP tunnel unavailable");
                                udp_enabled = false;
                                udp_out = None;
                                if let Some(h) = udp_task.take() {
                                    h.abort();
                                }
                            }
                        }
                    }
                }
            }
            response = async {
                match udp_in.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if udp_enabled => {
                match response {
                    Some((target, payload)) => {
                        if let Some(dst) = client_udp {
                            match encode_udp_datagram(&target, &payload) {
                                Ok(packet) if packet.len() <= MAX_UDP_PAYLOAD => {
                                    if let Err(e) = udp.send_to(&packet, dst).await {
                                        trace(&format!(
                                            "client: failed to send UDP response to {dst}: {e}"
                                        ));
                                    }
                                }
                                Ok(_) => trace("client: UDP response too large for SOCKS"),
                                Err(e) => trace(&format!(
                                    "client: failed to encode UDP response: {e:#}"
                                )),
                            }
                        }
                    }
                    None => {
                        trace("client: UDP tunnel closed");
                        udp_enabled = false;
                        udp_out = None;
                        if let Some(h) = udp_task.take() {
                            h.abort();
                        }
                    }
                }
            }
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(e)) = joined {
                    trace(&format!("client: UDP query task failed: {e}"));
                }
            }
        }
    }

    if let Some(h) = udp_task.take() {
        h.abort();
    }
    tasks.abort_all();
    trace("client: UDP ASSOCIATE closed");
    Ok(())
}

fn spawn_udp_tunnel(
    cfg: &ClientConfig,
    auth: &ClientAuth,
) -> (
    mpsc::Sender<(Target, Vec<u8>)>,
    mpsc::Receiver<(Target, Vec<u8>)>,
    tokio::task::JoinHandle<()>,
) {
    let cfg = cfg.clone();
    let auth = auth.clone();
    let (out_tx, out_rx) = mpsc::channel(UDP_QUEUE);
    let (in_tx, in_rx) = mpsc::channel(UDP_QUEUE);
    let task = tokio::spawn(async move {
        run_udp_tunnel(cfg, auth, out_rx, in_tx).await;
    });
    (out_tx, in_rx, task)
}

async fn run_udp_tunnel(
    cfg: ClientConfig,
    auth: ClientAuth,
    mut out_rx: mpsc::Receiver<(Target, Vec<u8>)>,
    in_tx: mpsc::Sender<(Target, Vec<u8>)>,
) {
    let mut tunnel: Option<(TlsReader, TlsWriter)> = None;
    loop {
        if tunnel.is_none() {
            let Some((target, payload)) = out_rx.recv().await else {
                return;
            };
            match dial_udp_tunnel(&cfg, &auth).await {
                Ok((tr, tw)) => {
                    tunnel = Some((tr, tw));
                    let (_, tw) = tunnel.as_mut().expect("tunnel just stored");
                    if let Err(e) = send_udp_frame(tw, &target, &payload).await {
                        trace(&format!("client: UDP tunnel send failed: {e:#}"));
                        return;
                    }
                }
                Err(e) => {
                    trace(&format!("client: UDP tunnel unavailable: {e:#}"));
                    return;
                }
            }
            continue;
        }

        let (tr, tw) = tunnel.as_mut().expect("tunnel present");
        tokio::select! {
            msg = out_rx.recv() => {
                let Some((target, payload)) = msg else {
                    return;
                };
                if let Err(e) = send_udp_frame(tw, &target, &payload).await {
                    trace(&format!("client: UDP tunnel send failed: {e:#}"));
                    return;
                }
            }
            frame = read_frame(tr) => {
                match frame {
                    Ok(Some(f)) if f.typ == FRAME_UDP_DATA => {
                        match parse_udp_payload(&f.payload) {
                            Ok((target, payload)) => {
                                if in_tx.try_send((target, payload.to_vec())).is_err() {
                                    trace("client: UDP response queue full, dropping datagram");
                                }
                            }
                            Err(e) => trace(&format!(
                                "client: bad UDP frame from server: {e:#}"
                            )),
                        }
                    }
                    Ok(Some(f)) => {
                        trace(&format!(
                            "client: unexpected frame type {} on UDP tunnel",
                            f.typ
                        ));
                        return;
                    }
                    Ok(None) => {
                        trace("client: UDP tunnel closed by server");
                        return;
                    }
                    Err(e) => {
                        trace(&format!("client: UDP tunnel read failed: {e:#}"));
                        return;
                    }
                }
            }
        }
    }
}

async fn dial_udp_tunnel(cfg: &ClientConfig, auth: &ClientAuth) -> Result<(TlsReader, TlsWriter)> {
    let (mut tr, mut tw) = dial_tunnel(cfg, auth).await?;
    write_frame(&mut tw, FRAME_UDP_ASSOCIATE, &[]).await?;
    let status = read_frame(&mut tr)
        .await?
        .ok_or_else(|| anyhow!("server closed before UDP status"))?;
    if status.typ != FRAME_STATUS || status.payload.len() != 1 {
        bail!("bad UDP status frame");
    }
    if status.payload[0] != 0 {
        bail!("server does not support general UDP");
    }
    Ok((tr, tw))
}

async fn send_udp_frame(tw: &mut TlsWriter, target: &Target, payload: &[u8]) -> Result<()> {
    let encoded = encode_udp_payload(target, payload)?;
    if encoded.len() > MAX_UDP_FRAME_PAYLOAD {
        bail!("UDP datagram too large: {}", payload.len());
    }
    write_frame(tw, FRAME_UDP_DATA, &encoded).await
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

    let first = read_frame(&mut tr)
        .await?
        .ok_or_else(|| anyhow!("connection closed before request"))?;
    match first.typ {
        FRAME_REQUEST => {
            let req = Request::parse(&first.payload)?;
            handle_server_tcp(tr, tw, req).await
        }
        FRAME_UDP_ASSOCIATE => {
            if !cfg.udp {
                trace("server: UDP association rejected by config");
                let _ = write_frame(&mut tw, FRAME_STATUS, &[1]).await;
                let _ = tw.write_close_notify().await;
                let _ = tw.shutdown().await;
                return Ok(());
            }
            handle_server_udp(tr, tw).await
        }
        other => bail!("expected REQUEST or UDP_ASSOCIATE frame, got {other}"),
    }
}

async fn handle_server_tcp(tr: TlsReader, mut tw: TlsWriter, req: Request) -> Result<()> {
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

async fn handle_server_udp(mut tr: TlsReader, mut tw: TlsWriter) -> Result<()> {
    let sock4 = match UdpSocket::bind(("0.0.0.0", 0)).await {
        Ok(s) => Some(s),
        Err(e) => {
            trace(&format!("server: bind IPv4 UDP socket failed: {e}"));
            None
        }
    };
    let sock6 = match UdpSocket::bind(("::", 0)).await {
        Ok(s) => Some(s),
        Err(e) => {
            trace(&format!("server: bind IPv6 UDP socket failed: {e}"));
            None
        }
    };
    if sock4.is_none() && sock6.is_none() {
        let _ = write_frame(&mut tw, FRAME_STATUS, &[1]).await;
        let _ = tw.write_close_notify().await;
        let _ = tw.shutdown().await;
        return Ok(());
    }
    write_frame(&mut tw, FRAME_STATUS, &[0]).await?;
    trace("server: UDP association relay started");

    let mut cache: HashMap<(String, u16), SocketAddr> = HashMap::new();
    // Only relay datagrams from addresses this association has sent to. This
    // keeps the ephemeral server socket from acting as an open reflector.
    let mut contacted: HashSet<SocketAddr> = HashSet::new();
    let mut buf4 = vec![0u8; MAX_UDP_PAYLOAD];
    let mut buf6 = vec![0u8; MAX_UDP_PAYLOAD];

    loop {
        tokio::select! {
            frame = read_frame(&mut tr) => {
                let Some(f) = frame? else { break };
                if f.typ != FRAME_UDP_DATA {
                    bail!("unexpected frame type {} on UDP tunnel", f.typ);
                }
                let (target, datagram) = parse_udp_payload(&f.payload)?;
                let dst = match resolve_udp_dest(&target, &mut cache).await {
                    Ok(a) => a,
                    Err(e) => {
                        trace(&format!(
                            "server: cannot resolve UDP target {}: {e:#}",
                            target.connect_string()
                        ));
                        continue;
                    }
                };
                let dst = canonical_addr(dst);
                let result = match dst {
                    SocketAddr::V4(sa) => match sock4.as_ref() {
                        Some(s) => s.send_to(datagram, sa).await.map(|_| ()),
                        None => continue,
                    },
                    SocketAddr::V6(sa) => match sock6.as_ref() {
                        Some(s) => s.send_to(datagram, sa).await.map(|_| ()),
                        None => continue,
                    },
                };
                if result.is_ok() {
                    contacted.insert(dst);
                }
                if let Err(e) = result {
                    trace(&format!(
                        "server: UDP send to {} failed: {e}",
                        dst
                    ));
                }
            }
            recv = async {
                sock4.as_ref().expect("guarded").recv_from(&mut buf4).await
            }, if sock4.is_some() => {
                match recv {
                    Ok((n, src)) => {
                        let src = canonical_addr(src);
                        if !contacted.contains(&src) {
                            continue;
                        }
                        let target = Target::Ip(src);
                        match encode_udp_payload(&target, &buf4[..n]) {
                            Ok(payload) => write_frame(&mut tw, FRAME_UDP_DATA, &payload).await?,
                            Err(e) => trace(&format!(
                                "server: failed to encode UDP response: {e:#}"
                            )),
                        }
                    }
                    Err(e) => trace(&format!("server: UDP IPv4 recv error: {e}")),
                }
            }
            recv = async {
                sock6.as_ref().expect("guarded").recv_from(&mut buf6).await
            }, if sock6.is_some() => {
                match recv {
                    Ok((n, src)) => {
                        let src = canonical_addr(src);
                        if !contacted.contains(&src) {
                            continue;
                        }
                        let target = Target::Ip(src);
                        match encode_udp_payload(&target, &buf6[..n]) {
                            Ok(payload) => write_frame(&mut tw, FRAME_UDP_DATA, &payload).await?,
                            Err(e) => trace(&format!(
                                "server: failed to encode UDP response: {e:#}"
                            )),
                        }
                    }
                    Err(e) => trace(&format!("server: UDP IPv6 recv error: {e}")),
                }
            }
        }
    }

    let _ = tw.write_close_notify().await;
    let _ = tw.shutdown().await;
    trace("server: UDP association closed");
    Ok(())
}

async fn resolve_udp_dest(
    target: &Target,
    cache: &mut HashMap<(String, u16), SocketAddr>,
) -> Result<SocketAddr> {
    match target {
        Target::Ip(sa) => Ok(*sa),
        Target::Domain(domain, port) => {
            let key = (domain.clone(), *port);
            if let Some(sa) = cache.get(&key) {
                return Ok(*sa);
            }
            let resolved = tokio::net::lookup_host((domain.as_str(), *port))
                .await
                .with_context(|| format!("resolve {domain}:{port}"))?
                .next()
                .ok_or_else(|| anyhow!("no addresses for {domain}:{port}"))?;
            let resolved = canonical_addr(resolved);
            if cache.len() >= 256 {
                cache.clear();
            }
            cache.insert(key, resolved);
            Ok(resolved)
        }
    }
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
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
