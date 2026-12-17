use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::config::{
    decode_master, derive_identity, derive_psk, server_psk_resolver, ClientConfig, ServerConfig,
};
use crate::frame::{
    read_frame, write_data_frames, write_frame, Request, FRAME_DATA, FRAME_REQUEST, FRAME_SPLICE,
    FRAME_STATUS,
};
use crate::socks::{socks5_handshake, socks5_reply};
use crate::tls::{client_handshake, server_handshake, TlsReader, TlsWriter};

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

pub async fn handle_client(mut local: TcpStream, cfg: &ClientConfig) -> Result<()> {
    let _ = local.set_nodelay(true);
    let target = socks5_handshake(&mut local).await?;
    let master = decode_master(&cfg.master_secret)?;
    let identity = derive_identity(&master, &cfg.user);
    let psk = derive_psk(&master, &cfg.user);

    let proxy = TcpStream::connect(&cfg.server)
        .await
        .with_context(|| format!("connect proxy server {}", cfg.server))?;
    let _ = proxy.set_nodelay(true);
    let (pr, pw) = proxy.into_split();
    let (mut tls_r, mut tls_w) = client_handshake(pr, pw, &identity, &psk, &cfg.decoy_sni).await?;
    tls_w.set_padding(cfg.padding);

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

    let req = Request { target, splice_ok };
    write_frame(&mut tls_w, FRAME_REQUEST, &req.encode()).await?;
    let status = read_frame(&mut tls_r)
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
