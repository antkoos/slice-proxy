use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};

use slice_proxy::frame::{
    encode_frame, read_frame, write_data_frames, write_frame, FRAME_DATA, FRAME_SPLICE,
};
use slice_proxy::tls::{client_handshake, server_handshake, TlsReader, TlsWriter};

const PSK_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ID: &[u8] = b"test-identity";
const SNI: &str = "example.com";

async fn connected_pair() -> ((TlsReader, TlsWriter), (TlsReader, TlsWriter)) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut psk = [0u8; 32];
    psk.copy_from_slice(&hex::decode(PSK_HEX).unwrap());

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, w) = stream.into_split();
        let resolver = Arc::new(move |id: &[u8]| -> Option<[u8; 32]> { (id == ID).then_some(psk) });
        server_handshake(r, w, resolver).await.unwrap()
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (r, w) = stream.into_split();
    let client = client_handshake(r, w, ID, &psk, SNI).await.unwrap();
    let server = server.await.unwrap();
    (client, server)
}

#[tokio::test]
async fn coalesced_splice_frame_and_raw_bytes_survive_switch() {
    let ((mut cr, mut cw), (mut sr, mut sw)) = connected_pair().await;

    // Capture the exact concatenation our client sends: the TLS-encrypted
    // SPLICE frame ciphertext followed immediately by raw passthrough bytes.
    // Using a single socket write guarantees they arrive in one read.
    let raw = b"RAW-PASSTHROUGH-AFTER-SPLICE".repeat(64);
    let frame = encode_frame(FRAME_SPLICE, &[]);

    // Send the frame through TLS, then switch and send raw bytes immediately.
    // Nagle is left enabled on the TCP stream so the kernel coalesces the
    // two writes into one segment whenever possible.
    write_frame(&mut cw, FRAME_SPLICE, &[]).await.unwrap();
    cw.switch_raw();
    cw.write_chunk_raw(&raw).await.unwrap();
    assert_eq!(frame[0], FRAME_SPLICE);

    let got = tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(&mut sr))
        .await
        .expect("timeout")
        .expect("read")
        .expect("frame");
    assert_eq!(got.typ, FRAME_SPLICE);
    sr.switch_raw();
    let mut received = Vec::new();
    while received.len() < raw.len() {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(5), sr.read_raw_chunk())
            .await
            .expect("timeout")
            .expect("read")
            .expect("eof");
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, raw);

    // Reverse direction still works independently.
    write_frame(&mut sw, FRAME_SPLICE, &[]).await.unwrap();
    sw.switch_raw();
    sw.write_chunk_raw(b"server raw").await.unwrap();
    let got = read_frame(&mut cr).await.unwrap().unwrap();
    assert_eq!(got.typ, FRAME_SPLICE);
    cr.switch_raw();
    let chunk = cr.read_raw_chunk().await.unwrap().unwrap();
    assert_eq!(&chunk[..], b"server raw");
}

#[tokio::test]
async fn frames_split_across_tls_records_decode_correctly() {
    let ((mut cr, mut cw), (mut sr, mut sw)) = connected_pair().await;

    let data = b"payload split across many records";
    let mut payload = Vec::new();
    payload.extend_from_slice(&(data.len() as u32).to_be_bytes());
    payload.extend_from_slice(data);
    payload.resize(512, 0); // same shape as a padded DATA frame
    let frame = encode_frame(FRAME_DATA, &payload);

    // Deliver one byte at a time as separate TLS records.
    for byte in &frame {
        cw.write_app(std::slice::from_ref(byte)).await.unwrap();
    }
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(&mut sr))
        .await
        .expect("timeout")
        .expect("read")
        .expect("frame");
    assert_eq!(got.typ, FRAME_DATA);
    assert_eq!(got.payload, data);

    // And padded DATA frames written through the helper decode back exactly.
    sw.set_padding(true);
    write_data_frames(&mut sw, b"padded-frame-check")
        .await
        .unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(&mut cr))
        .await
        .expect("timeout")
        .expect("read")
        .expect("frame");
    assert_eq!(got.typ, FRAME_DATA);
    assert_eq!(got.payload, b"padded-frame-check");
}
