use anyhow::{anyhow, bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::frame::Target;

pub async fn socks5_handshake(stream: &mut TcpStream) -> Result<Target> {
    // Greeting
    let mut hdr = [0u8; 2];
    stream
        .read_exact(&mut hdr)
        .await
        .context("socks greeting")?;
    if hdr[0] != 5 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .context("socks methods")?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff]).await?;
        bail!("client does not support no-auth");
    }
    stream
        .write_all(&[5, 0])
        .await
        .context("socks method reply")?;

    // Request
    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await.context("socks request")?;
    if req[0] != 5 {
        bail!("bad SOCKS version");
    }
    if req[1] != 1 {
        let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        bail!("unsupported SOCKS command {}", req[1]);
    }
    let target = match req[3] {
        1 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Target::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        4 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))
        }
        3 => {
            let len = stream.read_u8().await? as usize;
            let mut d = vec![0u8; len];
            stream.read_exact(&mut d).await?;
            let port = stream.read_u16().await?;
            let domain = String::from_utf8(d).context("domain not utf8")?;
            Target::Domain(domain, port)
        }
        other => {
            let _ = stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(anyhow!("unsupported address type {other}"));
        }
    };
    Ok(target)
}

pub async fn socks5_reply(stream: &mut TcpStream, code: u8) -> Result<()> {
    stream
        .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .context("socks reply")?;
    Ok(())
}
