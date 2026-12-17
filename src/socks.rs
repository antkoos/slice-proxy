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

/// A SOCKS5 UDP request datagram (RFC 1928 section 7). Fragmented datagrams
/// (FRAG != 0) are rejected by the parser; DNS never needs them.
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
    let rest = &buf[4..];
    match buf[3] {
        1 => {
            if rest.len() < 6 {
                bail!("short SOCKS UDP IPv4 header");
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(UdpDatagram {
                target: Target::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                payload: &rest[6..],
            })
        }
        4 => {
            if rest.len() < 18 {
                bail!("short SOCKS UDP IPv6 header");
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&rest[..16]);
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(UdpDatagram {
                target: Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port)),
                payload: &rest[18..],
            })
        }
        3 => {
            if rest.is_empty() {
                bail!("short SOCKS UDP domain header");
            }
            let len = rest[0] as usize;
            if len == 0 || rest.len() < 1 + len + 2 {
                bail!("bad SOCKS UDP domain header");
            }
            let domain = std::str::from_utf8(&rest[1..1 + len])
                .context("SOCKS UDP domain not utf8")?
                .to_string();
            let port = u16::from_be_bytes([rest[1 + len], rest[2 + len]]);
            Ok(UdpDatagram {
                target: Target::Domain(domain, port),
                payload: &rest[3 + len..],
            })
        }
        other => bail!("unsupported SOCKS UDP address type {other}"),
    }
}

pub fn encode_udp_datagram(target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + 22 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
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
                bail!("SOCKS UDP domain length out of range: {}", bytes.len());
            }
            out.push(3);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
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
