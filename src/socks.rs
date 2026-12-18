use anyhow::{anyhow, bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::frame::Target;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocksCommand {
    Connect(Target),
    UdpAssociate,
}

pub async fn socks5_handshake(stream: &mut TcpStream) -> Result<SocksCommand> {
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
    let cmd = req[1];
    if cmd != 1 && cmd != 3 {
        let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        bail!("unsupported SOCKS command {cmd}");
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
    match cmd {
        1 => Ok(SocksCommand::Connect(target)),
        3 => Ok(SocksCommand::UdpAssociate),
        _ => unreachable!(),
    }
}

pub async fn socks5_reply(stream: &mut TcpStream, code: u8) -> Result<()> {
    socks5_reply_addr(
        stream,
        code,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .await
}

pub async fn socks5_reply_addr(stream: &mut TcpStream, code: u8, addr: SocketAddr) -> Result<()> {
    let mut out = Vec::with_capacity(22);
    out.extend_from_slice(&[5, code, 0]);
    match addr {
        SocketAddr::V4(sa) => {
            out.push(1);
            out.extend_from_slice(&sa.ip().octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
        SocketAddr::V6(sa) => {
            out.push(4);
            out.extend_from_slice(&sa.ip().octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
    }
    stream.write_all(&out).await.context("socks reply")?;
    Ok(())
}

async fn socks5_client_greeting(stream: &mut TcpStream) -> Result<()> {
    stream
        .write_all(&[5, 1, 0])
        .await
        .context("upstream SOCKS5 greeting")?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .context("upstream SOCKS5 method reply")?;
    if reply[0] != 5 {
        bail!("upstream is not SOCKS5");
    }
    if reply[1] != 0 {
        bail!("upstream SOCKS5 requires unsupported method {}", reply[1]);
    }
    Ok(())
}

async fn socks5_client_request(
    stream: &mut TcpStream,
    cmd: u8,
    target: &Target,
) -> Result<(u8, Target)> {
    let mut out = Vec::with_capacity(4 + 22);
    out.extend_from_slice(&[5, cmd, 0]);
    encode_target(target, &mut out)?;
    stream
        .write_all(&out)
        .await
        .context("upstream SOCKS5 request")?;
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .context("upstream SOCKS5 reply header")?;
    if hdr[0] != 5 {
        bail!("bad upstream SOCKS5 reply version");
    }
    let rep = hdr[1];
    let bound = match hdr[3] {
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
            let domain = String::from_utf8(d).context("upstream SOCKS5 domain not utf8")?;
            Target::Domain(domain, port)
        }
        other => bail!("unsupported upstream SOCKS5 reply address type {other}"),
    };
    Ok((rep, bound))
}

/// Perform a no-auth SOCKS5 CONNECT through an upstream proxy.
pub async fn socks5_connect_upstream(stream: &mut TcpStream, target: &Target) -> Result<()> {
    socks5_client_greeting(stream).await?;
    let (rep, _) = socks5_client_request(stream, 1, target).await?;
    if rep != 0 {
        bail!("upstream SOCKS5 CONNECT failed (code {rep})");
    }
    Ok(())
}

/// Perform a no-auth SOCKS5 UDP ASSOCIATE and return the upstream UDP relay.
pub async fn socks5_udp_associate_upstream(stream: &mut TcpStream) -> Result<SocketAddr> {
    socks5_client_greeting(stream).await?;
    let unspecified = Target::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let (rep, bound) = socks5_client_request(stream, 3, &unspecified).await?;
    if rep != 0 {
        bail!("upstream SOCKS5 UDP ASSOCIATE failed (code {rep})");
    }
    let peer = stream.peer_addr().context("upstream SOCKS5 peer address")?;
    let relay = match bound {
        Target::Ip(sa) => {
            if sa.ip().is_unspecified() {
                SocketAddr::new(peer.ip(), sa.port())
            } else {
                SocketAddr::new(sa.ip().to_canonical(), sa.port())
            }
        }
        Target::Domain(domain, port) => tokio::net::lookup_host((domain.as_str(), port))
            .await
            .with_context(|| format!("resolve upstream UDP relay {domain}:{port}"))?
            .next()
            .ok_or_else(|| anyhow!("no addresses for upstream UDP relay {domain}:{port}"))?,
    };
    if relay.port() == 0 {
        bail!("upstream SOCKS5 returned UDP relay port 0");
    }
    Ok(relay)
}

/// Encode a target in SOCKS5 address form (ATYP + address + port).
pub fn encode_target(target: &Target, out: &mut Vec<u8>) -> Result<()> {
    match target {
        Target::Ip(SocketAddr::V4(sa)) => {
            out.push(1);
            out.extend_from_slice(&sa.ip().octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
        Target::Ip(SocketAddr::V6(sa)) => {
            out.push(4);
            out.extend_from_slice(&sa.ip().octets());
            out.extend_from_slice(&sa.port().to_be_bytes());
        }
        Target::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                bail!("domain length out of range: {}", bytes.len());
            }
            out.push(3);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Parse a target in SOCKS5 address form, returning it and the bytes consumed.
pub fn parse_target(buf: &[u8]) -> Result<(Target, usize)> {
    let Some(&atyp) = buf.first() else {
        bail!("short address header");
    };
    match atyp {
        1 => {
            if buf.len() < 7 {
                bail!("short IPv4 address header");
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Target::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        4 => {
            if buf.len() < 19 {
                bail!("short IPv6 address header");
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port)),
                19,
            ))
        }
        3 => {
            if buf.len() < 2 {
                bail!("short domain address header");
            }
            let len = buf[1] as usize;
            if len == 0 || buf.len() < 2 + len + 2 {
                bail!("bad domain address header");
            }
            let domain = std::str::from_utf8(&buf[2..2 + len])
                .context("domain not utf8")?
                .to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((Target::Domain(domain, port), 4 + len))
        }
        other => bail!("unsupported address type {other}"),
    }
}

/// A SOCKS5 UDP request datagram (RFC 1928 section 7). Fragmented datagrams
/// (FRAG != 0) are rejected by the parser.
pub struct UdpDatagram<'a> {
    pub target: Target,
    pub payload: &'a [u8],
}

pub fn parse_udp_datagram(buf: &[u8]) -> Result<UdpDatagram<'_>> {
    if buf.len() < 4 {
        bail!("short SOCKS UDP datagram");
    }
    if buf[0] != 0 || buf[1] != 0 {
        bail!("nonzero SOCKS UDP reserved field");
    }
    if buf[2] != 0 {
        bail!("fragmented SOCKS UDP datagrams are not supported");
    }
    let (target, used) = parse_target(&buf[3..])?;
    Ok(UdpDatagram {
        target,
        payload: &buf[3 + used..],
    })
}

pub fn encode_udp_datagram(target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + 22 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    encode_target(target, &mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn roundtrip(target: Target) {
        let pkt = encode_udp_datagram(&target, b"dns-payload").unwrap();
        let parsed = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(parsed.target, target);
        assert_eq!(parsed.payload, b"dns-payload");
    }

    #[test]
    fn udp_datagram_roundtrip() {
        roundtrip(Target::Ip(SocketAddr::from_str("8.8.8.8:53").unwrap()));
        roundtrip(Target::Ip(
            SocketAddr::from_str("[2001:4860:4860::8888]:53").unwrap(),
        ));
        roundtrip(Target::Domain("dns.example".to_string(), 53));
    }

    #[test]
    fn udp_datagram_rejects_fragments_and_short_headers() {
        let mut pkt = encode_udp_datagram(
            &Target::Ip(SocketAddr::from_str("8.8.8.8:53").unwrap()),
            b"x",
        )
        .unwrap();
        pkt[2] = 1;
        assert!(parse_udp_datagram(&pkt).is_err());
        assert!(parse_udp_datagram(&[0, 0, 0, 1, 1, 2, 3]).is_err());
    }
}
