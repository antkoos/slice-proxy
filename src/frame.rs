use crate::socks::{encode_target, parse_target};
use crate::tls::{TlsReader, TlsWriter};
use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const FRAME_REQUEST: u8 = 1;
pub const FRAME_DATA: u8 = 2;
pub const FRAME_SPLICE: u8 = 3;
pub const FRAME_STATUS: u8 = 4;
/// Client -> server: start a persistent UDP relay for this tunnel.
pub const FRAME_UDP_ASSOCIATE: u8 = 5;
/// Both directions: SOCKS5 address + one raw UDP datagram.
pub const FRAME_UDP_DATA: u8 = 6;

/// Maximum payload carried in a single TCP DATA/control frame (excluding the
/// 5-byte header).
pub const MAX_FRAME_PAYLOAD: usize = 16384;

/// UDP frames carry a full datagram (up to 65,507 bytes) plus a SOCKS address
/// header (at most 259 bytes for a domain name).
pub const MAX_UDP_FRAME_PAYLOAD: usize = 65_800;

pub fn max_frame_payload(typ: u8) -> usize {
    if typ == FRAME_UDP_DATA {
        MAX_UDP_FRAME_PAYLOAD
    } else {
        MAX_FRAME_PAYLOAD
    }
}

/// DATA frames begin with a 4-byte real-length prefix so trailing zero padding
/// can be stripped on read (OpenSSL does not expose TLS 1.3 record padding).
const DATA_LEN_PREFIX: usize = 4;
const MAX_DATA_CHUNK: usize = MAX_FRAME_PAYLOAD - DATA_LEN_PREFIX;

pub const SIZE_CLASSES: [usize; 6] = [512, 1024, 2048, 4096, 8192, 16384];

pub struct Frame {
    pub typ: u8,
    pub payload: Vec<u8>,
}

pub fn encode_frame(typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(typ);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub async fn write_frame(w: &mut TlsWriter, typ: u8, payload: &[u8]) -> Result<()> {
    let max = max_frame_payload(typ);
    if payload.len() > max {
        bail!("frame payload too large: {}", payload.len());
    }
    let f = encode_frame(typ, payload);
    w.write_app(&f).await?;
    Ok(())
}

/// Payload length for a DATA frame, rounded up to the next size class when
/// padding is enabled.
fn data_payload_len(real_len: usize, padding: bool) -> usize {
    let need = DATA_LEN_PREFIX + real_len;
    if !padding {
        return need;
    }
    SIZE_CLASSES
        .iter()
        .copied()
        .find(|c| *c >= need)
        .unwrap_or(MAX_FRAME_PAYLOAD)
}

pub async fn write_data_frames(w: &mut TlsWriter, data: &[u8]) -> Result<()> {
    let padding = w.padding();
    for chunk in data.chunks(MAX_DATA_CHUNK) {
        let total = data_payload_len(chunk.len(), padding);
        let mut payload = Vec::with_capacity(total);
        payload.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        payload.extend_from_slice(chunk);
        payload.resize(total, 0);
        write_frame(w, FRAME_DATA, &payload).await?;
    }
    Ok(())
}

pub async fn read_frame(r: &mut TlsReader) -> Result<Option<Frame>> {
    let header = match r.read_exact_app(5).await? {
        Some(h) => h,
        None => return Ok(None),
    };
    let typ = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let max = max_frame_payload(typ);
    if len > max {
        bail!("frame payload too large: {len}");
    }
    let raw_payload = match r.read_exact_app(len).await? {
        Some(p) => p,
        None => bail!("unexpected EOF reading frame payload"),
    };
    let payload = if typ == FRAME_DATA {
        if raw_payload.len() < DATA_LEN_PREFIX {
            bail!("short DATA frame");
        }
        let real = u32::from_be_bytes([
            raw_payload[0],
            raw_payload[1],
            raw_payload[2],
            raw_payload[3],
        ]) as usize;
        if DATA_LEN_PREFIX + real > raw_payload.len() {
            bail!(
                "DATA frame real length {real} exceeds payload {}",
                raw_payload.len()
            );
        }
        raw_payload[DATA_LEN_PREFIX..DATA_LEN_PREFIX + real].to_vec()
    } else {
        raw_payload
    };
    Ok(Some(Frame { typ, payload }))
}

/// Encode a UDP frame payload: SOCKS5 address followed by the datagram.
pub fn encode_udp_payload(target: &Target, datagram: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(22 + datagram.len());
    encode_target(target, &mut out)?;
    out.extend_from_slice(datagram);
    Ok(out)
}

/// Parse a UDP frame payload into its destination/source address and datagram.
pub fn parse_udp_payload(buf: &[u8]) -> Result<(Target, &[u8])> {
    let (target, used) = parse_target(buf)?;
    Ok((target, &buf[used..]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn connect_string(&self) -> String {
        match self {
            Target::Ip(sa) => sa.to_string(),
            Target::Domain(d, p) => format!("{d}:{p}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub target: Target,
    pub splice_ok: bool,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(1); // version
        out.push(if self.splice_ok { 1 } else { 0 });
        match &self.target {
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
            Target::Domain(d, port) => {
                out.push(3);
                out.push(d.len() as u8);
                out.extend_from_slice(d.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < 3 {
            bail!("short request");
        }
        if buf[0] != 1 {
            bail!("unsupported request version {}", buf[0]);
        }
        let splice_ok = buf[1] & 1 != 0;
        let atype = buf[2];
        let rest = &buf[3..];
        let target = match atype {
            1 => {
                if rest.len() != 6 {
                    bail!("bad IPv4 request");
                }
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                Target::Ip(SocketAddr::new(IpAddr::V4(ip), port))
            }
            4 => {
                if rest.len() != 18 {
                    bail!("bad IPv6 request");
                }
                let mut o = [0u8; 16];
                o.copy_from_slice(&rest[..16]);
                let ip = Ipv6Addr::from(o);
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                Target::Ip(SocketAddr::new(IpAddr::V6(ip), port))
            }
            3 => {
                if rest.is_empty() {
                    bail!("bad domain request");
                }
                let n = rest[0] as usize;
                if rest.len() != 1 + n + 2 {
                    bail!("bad domain request length");
                }
                let d = std::str::from_utf8(&rest[1..1 + n])?.to_string();
                let port = u16::from_be_bytes([rest[1 + n], rest[1 + n + 1]]);
                Target::Domain(d, port)
            }
            other => bail!("unknown address type {other}"),
        };
        Ok(Self { target, splice_ok })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn roundtrip(target: Target, splice_ok: bool) {
        let req = Request {
            target: target.clone(),
            splice_ok,
        };
        let parsed = Request::parse(&req.encode()).unwrap();
        assert_eq!(parsed.target, target);
        assert_eq!(parsed.splice_ok, splice_ok);
    }

    #[test]
    fn request_codec_roundtrip() {
        roundtrip(
            Target::Ip(SocketAddr::from_str("127.0.0.1:443").unwrap()),
            true,
        );
        roundtrip(
            Target::Ip(SocketAddr::from_str("[2001:db8::1]:8080").unwrap()),
            false,
        );
        roundtrip(Target::Domain("example.com".to_string(), 443), true);
    }

    #[test]
    fn frame_codec() {
        let f = encode_frame(FRAME_DATA, b"abc");
        assert_eq!(&f[..5], &[FRAME_DATA, 0, 0, 0, 3]);
        assert_eq!(&f[5..], b"abc");
    }

    #[test]
    fn data_payload_size_classes() {
        assert_eq!(data_payload_len(10, false), 14);
        assert_eq!(data_payload_len(10, true), 512);
        assert_eq!(data_payload_len(508, true), 512);
        assert_eq!(data_payload_len(509, true), 1024);
        assert_eq!(data_payload_len(16000, true), 16384);
        assert_eq!(data_payload_len(MAX_DATA_CHUNK, true), 16384);
    }

    #[test]
    fn udp_payload_codec_roundtrip() {
        for target in [
            Target::Ip(SocketAddr::from_str("127.0.0.1:4433").unwrap()),
            Target::Ip(SocketAddr::from_str("[2001:db8::1]:4433").unwrap()),
            Target::Domain("dtls.example".to_string(), 4433),
        ] {
            let payload = encode_udp_payload(&target, b"datagram").unwrap();
            let (parsed, data) = parse_udp_payload(&payload).unwrap();
            assert_eq!(parsed, target);
            assert_eq!(data, b"datagram");
        }
        let empty = encode_udp_payload(
            &Target::Ip(SocketAddr::from_str("127.0.0.1:9").unwrap()),
            &[],
        )
        .unwrap();
        let (_, data) = parse_udp_payload(&empty).unwrap();
        assert!(data.is_empty());
        assert!(parse_udp_payload(&[]).is_err());
        assert!(parse_udp_payload(&[9, 0, 0, 0]).is_err());
    }

    #[test]
    fn udp_frame_limit_fits_a_full_datagram() {
        assert_eq!(max_frame_payload(FRAME_DATA), MAX_FRAME_PAYLOAD);
        assert_eq!(max_frame_payload(FRAME_UDP_DATA), MAX_UDP_FRAME_PAYLOAD);
        let domain = "a".repeat(253);
        let payload =
            encode_udp_payload(&Target::Domain(domain, 65535), &vec![0u8; 65_507]).unwrap();
        assert!(payload.len() <= MAX_UDP_FRAME_PAYLOAD);
        let too_big = encode_udp_payload(
            &Target::Ip(SocketAddr::from_str("127.0.0.1:1").unwrap()),
            &vec![0u8; MAX_UDP_FRAME_PAYLOAD],
        )
        .unwrap();
        assert!(too_big.len() > MAX_UDP_FRAME_PAYLOAD);
    }
}
