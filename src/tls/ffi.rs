//! Thin FFI shim for the OpenSSL symbols that `openssl-sys` 0.9 does not expose:
//!
//! - TLS 1.3 external-PSK callbacks and session construction
//! - `SSL_CIPHER_find`
//!
//! Memory BIOs (`BIO_s_mem`, `BIO_new`, `BIO_read`, `BIO_write`, `SSL_set_bio`)
//! are already available through `openssl-sys`.

use std::ffi::c_uchar;
use std::os::raw::c_int;
use std::ptr;

use openssl_sys as ffi;

pub const SSL_ERROR_WANT_READ: c_int = 2;
pub const SSL_ERROR_WANT_WRITE: c_int = 3;
pub const SSL_ERROR_ZERO_RETURN: c_int = 6;

pub type PskUseCallback = unsafe extern "C" fn(
    ssl: *mut ffi::SSL,
    md: *const ffi::EVP_MD,
    id: *mut *const c_uchar,
    idlen: *mut usize,
    sess: *mut *mut ffi::SSL_SESSION,
) -> c_int;

pub type PskFindCallback = unsafe extern "C" fn(
    ssl: *mut ffi::SSL,
    identity: *const c_uchar,
    identity_len: usize,
    sess: *mut *mut ffi::SSL_SESSION,
) -> c_int;

extern "C" {
    pub fn SSL_CTX_set_psk_use_session_callback(ctx: *mut ffi::SSL_CTX, cb: Option<PskUseCallback>);
    pub fn SSL_CTX_set_psk_find_session_callback(
        ctx: *mut ffi::SSL_CTX,
        cb: Option<PskFindCallback>,
    );
    pub fn SSL_SESSION_new() -> *mut ffi::SSL_SESSION;
    pub fn SSL_SESSION_set1_master_key(
        s: *mut ffi::SSL_SESSION,
        key: *const c_uchar,
        len: usize,
    ) -> c_int;
    pub fn SSL_SESSION_set_cipher(
        s: *mut ffi::SSL_SESSION,
        cipher: *const ffi::SSL_CIPHER,
    ) -> c_int;
    pub fn SSL_SESSION_set_protocol_version(s: *mut ffi::SSL_SESSION, version: c_int) -> c_int;
    pub fn SSL_CIPHER_find(ssl: *mut ffi::SSL, ptr: *const c_uchar) -> *const ffi::SSL_CIPHER;
    pub fn BIO_free(bio: *mut ffi::BIO) -> c_int;
}

/// Build a TLS 1.3 `SSL_SESSION` carrying an external PSK for `TLS_AES_128_GCM_SHA256`.
///
/// Returns null on failure. On success the caller owns the returned session and
/// must hand it to OpenSSL (which frees it) or call `SSL_SESSION_free`.
pub unsafe fn make_psk_session(ssl: *mut ffi::SSL, psk: &[u8]) -> *mut ffi::SSL_SESSION {
    let sess = SSL_SESSION_new();
    if sess.is_null() {
        return ptr::null_mut();
    }
    let cipher_code = [0x13u8, 0x01]; // TLS_AES_128_GCM_SHA256
    let cipher = SSL_CIPHER_find(ssl, cipher_code.as_ptr());
    let ok = !cipher.is_null()
        && SSL_SESSION_set1_master_key(sess, psk.as_ptr(), psk.len()) == 1
        && SSL_SESSION_set_cipher(sess, cipher) == 1
        && SSL_SESSION_set_protocol_version(sess, ffi::TLS1_3_VERSION) == 1;
    if !ok {
        ffi::SSL_SESSION_free(sess);
        return ptr::null_mut();
    }
    sess
}

/// Create a new memory BIO. Returns null on failure.
pub unsafe fn new_mem_bio() -> *mut ffi::BIO {
    ffi::BIO_new(ffi::BIO_s_mem())
}

/// Drain all bytes currently buffered in a memory BIO.
pub unsafe fn drain_bio(bio: *mut ffi::BIO) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = ffi::BIO_read(
            bio,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as c_int,
        );
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

/// Feed bytes into a memory BIO, returning an error description on short write.
pub unsafe fn feed_bio(bio: *mut ffi::BIO, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let n = ffi::BIO_write(
        bio,
        data.as_ptr() as *const libc::c_void,
        data.len() as c_int,
    );
    if n as usize != data.len() {
        return Err(format!("BIO_write wrote {n} of {}", data.len()));
    }
    Ok(())
}
