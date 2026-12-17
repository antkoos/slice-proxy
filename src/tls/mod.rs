//! Outer TLS 1.3 external-PSK transport backed by OpenSSL.
//!
//! OpenSSL owns the handshake and record protection, but never owns the
//! socket: each connection uses two memory BIOs, and our async code pumps
//! bytes between the socket halves and those BIOs. That keeps the Vision-style
//! splice possible, because we can stop feeding a direction into OpenSSL at an
//! exact byte boundary and forward the remaining bytes raw.

pub mod ffi;

use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, bail, Context, Result};
use foreign_types_shared::ForeignType;
use openssl::error::ErrorStack;
use openssl::ex_data::Index;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslSessionCacheMode, SslVerifyMode,
    SslVersion,
};
use openssl_sys as sys;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const SSL_ERROR_SYSCALL: libc::c_int = 5;

/// Resolves an opaque PSK identity to a 32-byte pre-shared key.
pub type PskResolver = Arc<dyn Fn(&[u8]) -> Option<[u8; 32]> + Send + Sync>;

struct ClientPsk {
    identity: Vec<u8>,
    psk: [u8; 32],
}

static CLIENT_PSK_INDEX: OnceLock<Index<Ssl, ClientPsk>> = OnceLock::new();
static SERVER_RESOLVER_INDEX: OnceLock<Index<Ssl, PskResolver>> = OnceLock::new();

fn client_psk_index() -> Index<Ssl, ClientPsk> {
    *CLIENT_PSK_INDEX
        .get_or_init(|| Ssl::new_ex_index::<ClientPsk>().expect("allocate SSL ex_data index"))
}

fn server_resolver_index() -> Index<Ssl, PskResolver> {
    *SERVER_RESOLVER_INDEX
        .get_or_init(|| Ssl::new_ex_index::<PskResolver>().expect("allocate SSL ex_data index"))
}

unsafe extern "C" fn client_psk_cb(
    ssl: *mut sys::SSL,
    _md: *const sys::EVP_MD,
    id: *mut *const libc::c_uchar,
    idlen: *mut usize,
    sess: *mut *mut sys::SSL_SESSION,
) -> libc::c_int {
    let data = sys::SSL_get_ex_data(ssl, client_psk_index().as_raw()) as *const ClientPsk;
    if data.is_null() {
        return 0;
    }
    let client_psk = &*data;
    *id = client_psk.identity.as_ptr();
    *idlen = client_psk.identity.len();
    let session = ffi::make_psk_session(ssl, &client_psk.psk);
    if session.is_null() {
        return 0;
    }
    *sess = session;
    1
}

unsafe extern "C" fn server_psk_cb(
    ssl: *mut sys::SSL,
    identity: *const libc::c_uchar,
    identity_len: usize,
    sess: *mut *mut sys::SSL_SESSION,
) -> libc::c_int {
    let data = sys::SSL_get_ex_data(ssl, server_resolver_index().as_raw()) as *const PskResolver;
    if data.is_null() {
        return 0;
    }
    let resolver = &*data;
    let id = std::slice::from_raw_parts(identity, identity_len);
    let Some(psk) = resolver(id) else {
        return 0;
    };
    let session = ffi::make_psk_session(ssl, &psk);
    if session.is_null() {
        return 0;
    }
    *sess = session;
    1
}

static CLIENT_CTX: OnceLock<Result<SslContext, String>> = OnceLock::new();
static SERVER_CTX: OnceLock<Result<SslContext, String>> = OnceLock::new();

fn build_ctx(server: bool) -> Result<SslContext, String> {
    let method = if server {
        SslMethod::tls_server()
    } else {
        SslMethod::tls_client()
    };
    let mut builder = SslContextBuilder::new(method).map_err(|e| e.to_string())?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder
        .set_ciphersuites("TLS_AES_128_GCM_SHA256")
        .map_err(|e| e.to_string())?;
    builder
        .set_groups_list("X25519")
        .map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.set_options(SslOptions::IGNORE_UNEXPECTED_EOF);
    builder.set_num_tickets(0).map_err(|e| e.to_string())?;
    if server {
        unsafe {
            ffi::SSL_CTX_set_psk_find_session_callback(builder.as_ptr(), Some(server_psk_cb));
        }
    } else {
        builder
            .set_alpn_protos(b"\x02h2\x08http/1.1")
            .map_err(|e| e.to_string())?;
        unsafe {
            ffi::SSL_CTX_set_psk_use_session_callback(builder.as_ptr(), Some(client_psk_cb));
        }
    }
    Ok(builder.build())
}

fn client_ctx() -> Result<&'static SslContext> {
    match CLIENT_CTX.get_or_init(|| build_ctx(false)) {
        Ok(ctx) => Ok(ctx),
        Err(e) => Err(anyhow!("build OpenSSL client context: {e}")),
    }
}

fn server_ctx() -> Result<&'static SslContext> {
    match SERVER_CTX.get_or_init(|| build_ctx(true)) {
        Ok(ctx) => Ok(ctx),
        Err(e) => Err(anyhow!("build OpenSSL server context: {e}")),
    }
}

struct TlsShared {
    ssl: Mutex<Ssl>,
}

fn attach_mem_bios(ssl: &mut Ssl) -> Result<()> {
    let rbio = unsafe { ffi::new_mem_bio() };
    if rbio.is_null() {
        bail!("BIO_new(BIO_s_mem) failed for read BIO");
    }
    let wbio = unsafe { ffi::new_mem_bio() };
    if wbio.is_null() {
        unsafe { ffi::BIO_free(rbio) };
        bail!("BIO_new(BIO_s_mem) failed for write BIO");
    }
    // SSL_set_bio transfers ownership of both BIOs to the SSL object.
    unsafe { sys::SSL_set_bio(ssl.as_ptr(), rbio, wbio) };
    Ok(())
}

fn drain_wbio(ssl: &Ssl) -> Vec<u8> {
    let wbio = unsafe { sys::SSL_get_wbio(ssl.as_ptr()) };
    unsafe { ffi::drain_bio(wbio) }
}

fn feed_rbio(ssl: &Ssl, data: &[u8]) -> Result<()> {
    let rbio = unsafe { sys::SSL_get_rbio(ssl.as_ptr()) };
    unsafe { ffi::feed_bio(rbio, data).map_err(|e| anyhow!(e)) }
}

async fn drive_handshake(
    ssl: &mut Ssl,
    r: &mut OwnedReadHalf,
    w: &mut OwnedWriteHalf,
) -> Result<()> {
    let mut buf = vec![0u8; 16384];
    loop {
        let (ret, err, outgoing) = {
            let ptr = ssl.as_ptr();
            let ret = unsafe { sys::SSL_do_handshake(ptr) };
            let err = if ret == 1 {
                0
            } else {
                unsafe { sys::SSL_get_error(ptr, ret) }
            };
            (ret, err, drain_wbio(ssl))
        };
        // Always flush whatever the handshake wants to send before waiting.
        if !outgoing.is_empty() {
            w.write_all(&outgoing)
                .await
                .context("handshake: write socket")?;
        }
        if ret == 1 {
            return Ok(());
        }
        match err {
            ffi::SSL_ERROR_WANT_READ => {
                let n = r
                    .read(&mut buf)
                    .await
                    .context("handshake: read socket")?;
                if n == 0 {
                    bail!("EOF during TLS handshake");
                }
                feed_rbio(ssl, &buf[..n])?;
            }
            ffi::SSL_ERROR_WANT_WRITE => continue,
            _ => {
                let stack = ErrorStack::get();
                bail!("TLS handshake failed (ret={ret}, err={err}): {stack:?}");
            }
        }
    }
}

fn build_halves(ssl: Ssl, r: OwnedReadHalf, w: OwnedWriteHalf) -> (TlsReader, TlsWriter) {
    let shared = Arc::new(TlsShared { ssl: Mutex::new(ssl) });
    (
        TlsReader::new(r, shared.clone()),
        TlsWriter::new(w, shared),
    )
}

pub async fn client_handshake(
    r: OwnedReadHalf,
    w: OwnedWriteHalf,
    identity: &[u8],
    psk: &[u8; 32],
    sni: &str,
) -> Result<(TlsReader, TlsWriter)> {
    let ctx = client_ctx()?;
    let mut ssl = Ssl::new(ctx).context("create OpenSSL client SSL")?;
    ssl.set_connect_state();
    ssl.set_hostname(sni).context("set decoy SNI")?;
    ssl.set_ex_data(
        client_psk_index(),
        ClientPsk {
            identity: identity.to_vec(),
            psk: *psk,
        },
    );
    attach_mem_bios(&mut ssl)?;
    let mut r = r;
    let mut w = w;
    drive_handshake(&mut ssl, &mut r, &mut w).await?;
    Ok(build_halves(ssl, r, w))
}

pub async fn server_handshake(
    r: OwnedReadHalf,
    w: OwnedWriteHalf,
    resolver: PskResolver,
) -> Result<(TlsReader, TlsWriter)> {
    let ctx = server_ctx()?;
    let mut ssl = Ssl::new(ctx).context("create OpenSSL server SSL")?;
    ssl.set_accept_state();
    ssl.set_ex_data(server_resolver_index(), resolver);
    attach_mem_bios(&mut ssl)?;
    let mut r = r;
    let mut w = w;
    drive_handshake(&mut ssl, &mut r, &mut w).await?;
    Ok(build_halves(ssl, r, w))
}

pub struct TlsReader {
    half: OwnedReadHalf,
    shared: Arc<TlsShared>,
    raw: bool,
    /// Decrypted plaintext read from OpenSSL but not yet consumed by a frame.
    plain: Vec<u8>,
    plain_pos: usize,
    /// Bytes recovered when switching to raw (buffered plaintext + unconsumed
    /// bytes already fed into the OpenSSL read BIO).
    pending_raw: Vec<u8>,
}

impl TlsReader {
    fn new(half: OwnedReadHalf, shared: Arc<TlsShared>) -> Self {
        Self {
            half,
            shared,
            raw: false,
            plain: Vec::new(),
            plain_pos: 0,
            pending_raw: Vec::new(),
        }
    }

    pub fn is_raw(&self) -> bool {
        self.raw
    }

    /// Switch this direction to raw TCP passthrough.
    ///
    /// Any plaintext buffered by OpenSSL, or ciphertext bytes already read
    /// from the socket and fed into the read BIO but not consumed, belong to
    /// the raw stream (they were sent after the peer's SPLICE record) and are
    /// preserved for the next `read_raw_chunk` call.
    pub fn switch_raw(&mut self) {
        if self.raw {
            return;
        }
        self.raw = true;

        if self.plain_pos < self.plain.len() {
            self.pending_raw
                .extend_from_slice(&self.plain[self.plain_pos..]);
        }
        self.plain.clear();
        self.plain_pos = 0;

        let ssl = self.shared.ssl.lock().unwrap();
        let ptr = ssl.as_ptr();
        let mut buf = [0u8; 16384];
        unsafe {
            while sys::SSL_pending(ptr) > 0 {
                let n = sys::SSL_read(
                    ptr,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len() as libc::c_int,
                );
                if n <= 0 {
                    break;
                }
                self.pending_raw.extend_from_slice(&buf[..n as usize]);
            }
            let rbio = sys::SSL_get_rbio(ptr);
            loop {
                let n = sys::BIO_read(
                    rbio,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len() as libc::c_int,
                );
                if n <= 0 {
                    break;
                }
                self.pending_raw.extend_from_slice(&buf[..n as usize]);
            }
        }
    }

    pub fn into_raw(self) -> OwnedReadHalf {
        self.half
    }

    pub async fn read_raw_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if !self.pending_raw.is_empty() {
            return Ok(Some(std::mem::take(&mut self.pending_raw)));
        }
        let mut buf = vec![0u8; 16384];
        let n = self.half.read(&mut buf).await.context("raw read")?;
        if n == 0 {
            Ok(None)
        } else {
            buf.truncate(n);
            Ok(Some(buf))
        }
    }

    /// Read and decrypt one chunk of application data. `None` on
    /// close_notify / EOF.
    pub async fn read_app(&mut self) -> Result<Option<Vec<u8>>> {
        if self.raw {
            return self.read_raw_chunk().await;
        }
        if self.plain_pos < self.plain.len() {
            let data = self.plain[self.plain_pos..].to_vec();
            self.plain.clear();
            self.plain_pos = 0;
            return Ok(Some(data));
        }
        self.ssl_read_some().await
    }

    /// Read exactly `n` bytes of application plaintext. Returns `None` only if
    /// EOF occurs before any byte is read.
    pub async fn read_exact_app(&mut self, n: usize) -> Result<Option<Vec<u8>>> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            if self.plain_pos < self.plain.len() {
                let take = (n - out.len()).min(self.plain.len() - self.plain_pos);
                out.extend_from_slice(&self.plain[self.plain_pos..self.plain_pos + take]);
                self.plain_pos += take;
                if self.plain_pos == self.plain.len() {
                    self.plain.clear();
                    self.plain_pos = 0;
                }
                continue;
            }
            let next = if self.raw {
                self.read_raw_chunk().await?
            } else {
                self.ssl_read_some().await?
            };
            match next {
                Some(chunk) if !chunk.is_empty() => {
                    self.plain = chunk;
                    self.plain_pos = 0;
                }
                Some(_) => continue,
                None => {
                    if out.is_empty() {
                        return Ok(None);
                    }
                    bail!("unexpected EOF in the middle of a frame");
                }
            }
        }
        Ok(Some(out))
    }

    /// Convenience alias kept for callers/tests that used the old API.
    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        self.read_app().await
    }

    async fn ssl_read_some(&mut self) -> Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 16384];
        loop {
            let (ret, err, detail) = {
                let ssl = self.shared.ssl.lock().unwrap();
                let ptr = ssl.as_ptr();
                let ret = unsafe {
                    sys::SSL_read(
                        ptr,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len() as libc::c_int,
                    )
                };
                if ret > 0 {
                    return Ok(Some(buf[..ret as usize].to_vec()));
                }
                let err = unsafe { sys::SSL_get_error(ptr, ret) };
                let detail = if matches!(
                    err,
                    ffi::SSL_ERROR_WANT_READ
                        | ffi::SSL_ERROR_WANT_WRITE
                        | ffi::SSL_ERROR_ZERO_RETURN
                ) {
                    String::new()
                } else {
                    format!("{:?}", ErrorStack::get())
                };
                (ret, err, detail)
            };

            match err {
                ffi::SSL_ERROR_WANT_READ => {
                    let n = self
                        .half
                        .read(&mut buf)
                        .await
                        .context("read outer TLS socket")?;
                    if n == 0 {
                        return Ok(None);
                    }
                    let ssl = self.shared.ssl.lock().unwrap();
                    let ptr = ssl.as_ptr();
                    let rbio = unsafe { sys::SSL_get_rbio(ptr) };
                    unsafe { ffi::feed_bio(rbio, &buf[..n]).map_err(|e| anyhow!(e))? };
                }
                ffi::SSL_ERROR_WANT_WRITE => continue,
                ffi::SSL_ERROR_ZERO_RETURN => return Ok(None),
                _ => {
                    if ret == 0 && err == SSL_ERROR_SYSCALL {
                        return Ok(None);
                    }
                    bail!("TLS read failed (ret={ret}, err={err}): {detail}");
                }
            }
        }
    }
}

pub struct TlsWriter {
    half: OwnedWriteHalf,
    shared: Arc<TlsShared>,
    raw: bool,
    padding: bool,
}

impl TlsWriter {
    fn new(half: OwnedWriteHalf, shared: Arc<TlsShared>) -> Self {
        Self {
            half,
            shared,
            raw: false,
            padding: true,
        }
    }

    /// Enables/disables frame-layer size-class padding (applied by `frame`).
    pub fn set_padding(&mut self, enabled: bool) {
        self.padding = enabled;
    }

    pub fn padding(&self) -> bool {
        self.padding
    }

    pub fn is_raw(&self) -> bool {
        self.raw
    }

    pub fn switch_raw(&mut self) {
        self.raw = true;
    }

    pub async fn write_app(&mut self, data: &[u8]) -> Result<()> {
        if self.raw {
            return self.write_chunk_raw(data).await;
        }
        let ciphertext = {
            let ssl = self.shared.ssl.lock().unwrap();
            let ptr = ssl.as_ptr();
            let mut off = 0usize;
            while off < data.len() {
                let n = unsafe {
                    sys::SSL_write(
                        ptr,
                        data[off..].as_ptr() as *const libc::c_void,
                        (data.len() - off) as libc::c_int,
                    )
                };
                if n <= 0 {
                    let err = unsafe { sys::SSL_get_error(ptr, n) };
                    if err == ffi::SSL_ERROR_WANT_READ || err == ffi::SSL_ERROR_WANT_WRITE {
                        continue;
                    }
                    let stack = ErrorStack::get();
                    bail!("TLS write failed (ret={n}, err={err}): {stack:?}");
                }
                off += n as usize;
            }
            let wbio = unsafe { sys::SSL_get_wbio(ptr) };
            unsafe { ffi::drain_bio(wbio) }
        };
        if !ciphertext.is_empty() {
            self.half
                .write_all(&ciphertext)
                .await
                .context("write outer TLS socket")?;
        }
        Ok(())
    }

    pub async fn write_chunk_raw(&mut self, data: &[u8]) -> Result<()> {
        self.half.write_all(data).await.context("raw write")?;
        Ok(())
    }

    pub async fn write_close_notify(&mut self) -> Result<()> {
        if self.raw {
            return Ok(());
        }
        let ciphertext = {
            let ssl = self.shared.ssl.lock().unwrap();
            let ptr = ssl.as_ptr();
            // A single shutdown call sends close_notify. We do not wait for the
            // peer's close_notify, matching half-close semantics.
            let _ = unsafe { sys::SSL_shutdown(ptr) };
            let wbio = unsafe { sys::SSL_get_wbio(ptr) };
            unsafe { ffi::drain_bio(wbio) }
        };
        if !ciphertext.is_empty() {
            self.half
                .write_all(&ciphertext)
                .await
                .context("write close_notify")?;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.half
            .shutdown()
            .await
            .context("shutdown socket write")?;
        Ok(())
    }
}

/// Build a TCP-connected pair for tests / interop. Kept for API compatibility.
#[allow(dead_code)]
pub async fn connect_tcp(addr: &str) -> Result<tokio::net::TcpStream> {
    tokio::net::TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect {addr}"))
}
