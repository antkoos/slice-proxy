use anyhow::{bail, Result};

/// Build a minimal DNS SERVFAIL response for a query.
///
/// The response preserves the transaction ID, opcode, RD/CD bits and the
/// question section, and clears the answer/authority/additional counts. Any
/// EDNS/TSIG records in the query's additional section are intentionally not
/// echoed back.
pub fn servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_name(query, off)?;
        if off + 4 > query.len() {
            return None;
        }
        off += 4; // QTYPE + QCLASS
    }

    let orig_flags = u16::from_be_bytes([query[2], query[3]]);
    // QR=1, keep opcode + RD + CD, clear AA/TC/RA/Z/AD and set RCODE=SERVFAIL.
    let flags = 0x8000u16 | (orig_flags & 0x7910u16) | 0x0002u16;

    let mut out = Vec::with_capacity(off);
    out.extend_from_slice(&query[..12]);
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query[12..off]);
    Some(out)
}

/// Encode one DNS message with the RFC 1035 two-byte length prefix used by
/// DNS-over-TCP.
pub fn encode_tcp_message(message: &[u8]) -> Result<Vec<u8>> {
    if message.len() > u16::MAX as usize {
        bail!("DNS message too large for TCP framing: {}", message.len());
    }
    let mut out = Vec::with_capacity(2 + message.len());
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// Extract the first DNS message from an accumulated DNS-over-TCP byte stream.
pub fn parse_tcp_message(buf: &[u8]) -> Result<Vec<u8>> {
    if buf.len() < 2 {
        bail!("short DNS-over-TCP response ({} bytes)", buf.len());
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        bail!(
            "truncated DNS-over-TCP response: need {} bytes, have {}",
            2 + len,
            buf.len()
        );
    }
    Ok(buf[2..2 + len].to_vec())
}

fn skip_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *pkt.get(off)?;
        if len & 0xC0 == 0xC0 {
            // Compression pointer: two bytes and the name ends here.
            return (off + 2 <= pkt.len()).then_some(off + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        off += 1;
        if len == 0 {
            return Some(off);
        }
        off = off.checked_add(len as usize)?;
        if off > pkt.len() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> Vec<u8> {
        // ID 0x1234, RD, one question: example.com A IN
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        q
    }

    #[test]
    fn servfail_echoes_question_and_sets_rcode() {
        let q = query();
        let sf = servfail(&q).expect("servfail");
        assert_eq!(&sf[..2], &q[..2]);
        assert_eq!(sf[2] & 0x80, 0x80, "QR must be set");
        assert_eq!(sf[3] & 0x0f, 0x02, "RCODE must be SERVFAIL");
        assert_eq!(&sf[4..6], &[0, 1], "QDCOUNT preserved");
        assert_eq!(&sf[6..12], &[0; 6], "AN/NS/AR counts cleared");
        assert_eq!(&sf[12..], &q[12..], "question preserved");
    }

    #[test]
    fn servfail_rejects_short_and_malformed() {
        assert!(servfail(&[0u8; 11]).is_none());
        let mut bad = query();
        bad[12] = 63; // label overruns the packet
        assert!(servfail(&bad).is_none());
    }

    #[test]
    fn tcp_message_roundtrip_and_errors() {
        let q = query();
        let framed = encode_tcp_message(&q).unwrap();
        assert_eq!(&framed[..2], &(q.len() as u16).to_be_bytes());
        assert_eq!(parse_tcp_message(&framed).unwrap(), q);
        assert!(parse_tcp_message(&[0, 5, 1]).is_err());
        assert!(encode_tcp_message(&vec![0u8; 65536]).is_err());
    }
}
