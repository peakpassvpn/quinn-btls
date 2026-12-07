use crate::error::{br, br_zero_is_success, BoringResult, Error, Result};
use btls::error::ErrorStack;
use btls::pkey::{HasPrivate, PKey};
use btls::ssl::{Ssl, SslContext, SslContextRef, SslRef, SslSession};
use btls::x509::store::X509StoreBuilderRef;
use btls::x509::X509;
use btls_sys as bffi;
use bytes::{Buf, BufMut};
use foreign_types_shared::{ForeignType, ForeignTypeRef};
use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::fmt::{Display, Formatter};
use std::result::Result as StdResult;
use std::{ffi, fmt, mem, ptr, slice};

/// Converts a `(ptr, len)` pair from C into a byte slice.
///
/// Returns `Some(&[])` when `len == 0` without requiring `ptr` to be non-null,
/// and `None` when `len > 0` and `ptr` is null.
#[inline]
pub(crate) unsafe fn raw_slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

#[inline]
pub(crate) unsafe fn ssl_state_string(ssl: *const bffi::SSL) -> &'static str {
    if ssl.is_null() {
        return "unknown";
    }
    unsafe {
        bffi::SSL_state_string_long(ssl)
            .as_ref()
            .and_then(|s| CStr::from_ptr(s).to_str().ok())
            .unwrap_or("unknown")
    }
}

#[inline]
pub(crate) fn peer_quic_transport_params(ssl: &SslRef) -> Option<&[u8]> {
    let mut ptr: *const u8 = ptr::null();
    let mut len: usize = 0;

    unsafe {
        bffi::SSL_get_peer_quic_transport_params(ssl.as_ptr(), &mut ptr, &mut len);
        match raw_slice(ptr, len) {
            Some([]) | None => None,
            Some(params) => Some(params),
        }
    }
}

/// Provides additional methods to [SslContext] needed for QUIC.
pub trait QuicSslContext {
    fn set_options(&mut self, options: u32) -> u32;
    fn verify_peer(&mut self, verify: bool);
    fn set_quic_method(&mut self, method: &bffi::SSL_QUIC_METHOD) -> BoringResult;
    fn set_session_cache_mode(&mut self, mode: c_int) -> c_int;
    fn set_new_session_callback(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(ssl: *mut bffi::SSL, session: *mut bffi::SSL_SESSION) -> c_int,
        >,
    );
    fn set_info_callback(
        &mut self,
        cb: Option<unsafe extern "C" fn(ssl: *const bffi::SSL, type_: c_int, value: c_int)>,
    );
    fn set_keylog_callback(
        &mut self,
        cb: Option<unsafe extern "C" fn(ssl: *const bffi::SSL, line: *const c_char)>,
    );
    fn set_certificate(&mut self, cert: X509) -> BoringResult;
    fn load_certificate_from_pem_file(&mut self, path: &str) -> Result<()>;
    fn add_to_cert_chain(&mut self, cert: X509) -> BoringResult;
    fn load_cert_chain_from_pem_file(&mut self, path: &str) -> Result<()>;
    fn set_private_key<T: HasPrivate>(&mut self, key: PKey<T>) -> BoringResult;
    fn load_private_key_from_pem_file(&mut self, path: &str) -> Result<()>;
    fn check_private_key(&self) -> BoringResult;
    /// Returns a mutable reference to the context's certificate store.
    ///
    /// Do not call this method after attaching a shared [`btls::x509::store::X509Store`]
    /// (for example via [`btls::ssl::SslContextBuilder::set_cert_store_ref`] or
    /// [`btls::ssl::SslContextBuilder::set_cert_store`]); mutating a shared certificate
    /// store across contexts or threads is unsound.
    fn cert_store_mut(&mut self) -> &mut X509StoreBuilderRef;

    fn enable_early_data(&mut self, enable: bool);
    fn set_alpn_protos(&mut self, protos: &[u8]) -> BoringResult;
    fn set_alpn_select_cb(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(
                ssl: *mut bffi::SSL,
                out: *mut *const u8,
                out_len: *mut u8,
                in_: *const u8,
                in_len: c_uint,
                arg: *mut c_void,
            ) -> c_int,
        >,
    );
    fn set_server_name_cb(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(
                ssl: *mut bffi::SSL,
                out_alert: *mut c_int,
                arg: *mut c_void,
            ) -> c_int,
        >,
    );
    fn set_select_certificate_cb(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(
                arg1: *const bffi::SSL_CLIENT_HELLO,
            ) -> bffi::ssl_select_cert_result_t,
        >,
    );
}

impl QuicSslContext for SslContext {
    fn set_options(&mut self, options: u32) -> u32 {
        unsafe { bffi::SSL_CTX_set_options(self.as_ptr(), options) }
    }

    fn verify_peer(&mut self, verify: bool) {
        let mode = if verify {
            bffi::SSL_VERIFY_PEER | bffi::SSL_VERIFY_FAIL_IF_NO_PEER_CERT
        } else {
            bffi::SSL_VERIFY_NONE
        };

        unsafe { bffi::SSL_CTX_set_verify(self.as_ptr(), mode, None) }
    }

    fn set_quic_method(&mut self, method: &bffi::SSL_QUIC_METHOD) -> BoringResult {
        unsafe { br(bffi::SSL_CTX_set_quic_method(self.as_ptr(), method)) }
    }

    fn set_session_cache_mode(&mut self, mode: c_int) -> c_int {
        unsafe { bffi::SSL_CTX_set_session_cache_mode(self.as_ptr(), mode) }
    }

    fn set_new_session_callback(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(ssl: *mut bffi::SSL, session: *mut bffi::SSL_SESSION) -> c_int,
        >,
    ) {
        unsafe {
            bffi::SSL_CTX_sess_set_new_cb(self.as_ptr(), cb);
        }
    }

    fn set_info_callback(
        &mut self,
        cb: Option<unsafe extern "C" fn(ssl: *const bffi::SSL, type_: c_int, value: c_int)>,
    ) {
        unsafe { bffi::SSL_CTX_set_info_callback(self.as_ptr(), cb) }
    }

    fn set_keylog_callback(
        &mut self,
        cb: Option<unsafe extern "C" fn(ssl: *const bffi::SSL, line: *const c_char)>,
    ) {
        unsafe { bffi::SSL_CTX_set_keylog_callback(self.as_ptr(), cb) }
    }

    fn set_certificate(&mut self, cert: X509) -> BoringResult {
        unsafe {
            br(bffi::SSL_CTX_use_certificate(self.as_ptr(), cert.as_ptr()))?;
            mem::forget(cert);
            Ok(())
        }
    }

    fn load_certificate_from_pem_file(&mut self, path: &str) -> Result<()> {
        let path = ffi::CString::new(path)
            .map_err(|_| Error::invalid_input(format!("path contains a NUL byte: {path:?}")))?;
        unsafe {
            Ok(br(bffi::SSL_CTX_use_certificate_file(
                self.as_ptr(),
                path.as_ptr(),
                bffi::SSL_FILETYPE_PEM,
            ))?)
        }
    }

    fn add_to_cert_chain(&mut self, cert: X509) -> BoringResult {
        unsafe {
            br(bffi::SSL_CTX_add_extra_chain_cert(self.as_ptr(), cert.as_ptr()) as c_int)?;
            mem::forget(cert);
            Ok(())
        }
    }

    fn load_cert_chain_from_pem_file(&mut self, path: &str) -> Result<()> {
        let path = ffi::CString::new(path)
            .map_err(|_| Error::invalid_input(format!("path contains a NUL byte: {path:?}")))?;
        unsafe {
            Ok(br(bffi::SSL_CTX_use_certificate_chain_file(
                self.as_ptr(),
                path.as_ptr(),
            ))?)
        }
    }

    fn set_private_key<T: HasPrivate>(&mut self, key: PKey<T>) -> BoringResult {
        unsafe {
            br(bffi::SSL_CTX_use_PrivateKey(self.as_ptr(), key.as_ptr()))?;
            mem::forget(key);
            Ok(())
        }
    }

    fn load_private_key_from_pem_file(&mut self, path: &str) -> Result<()> {
        let path = ffi::CString::new(path)
            .map_err(|_| Error::invalid_input(format!("path contains a NUL byte: {path:?}")))?;

        unsafe {
            Ok(br(bffi::SSL_CTX_use_PrivateKey_file(
                self.as_ptr(),
                path.as_ptr(),
                bffi::SSL_FILETYPE_PEM,
            ))?)
        }
    }

    fn check_private_key(&self) -> BoringResult {
        unsafe { br(bffi::SSL_CTX_check_private_key(self.as_ptr())) }
    }

    fn cert_store_mut(&mut self) -> &mut X509StoreBuilderRef {
        unsafe { X509StoreBuilderRef::from_ptr_mut(bffi::SSL_CTX_get_cert_store(self.as_ptr())) }
    }

    fn enable_early_data(&mut self, enable: bool) {
        unsafe { bffi::SSL_CTX_set_early_data_enabled(self.as_ptr(), enable.into()) }
    }

    fn set_alpn_protos(&mut self, protos: &[u8]) -> BoringResult {
        unsafe {
            br_zero_is_success(bffi::SSL_CTX_set_alpn_protos(
                self.as_ptr(),
                protos.as_ptr(),
                protos.len() as _,
            ))
        }
    }

    fn set_alpn_select_cb(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(
                *mut bffi::SSL,
                *mut *const u8,
                *mut u8,
                *const u8,
                c_uint,
                *mut c_void,
            ) -> c_int,
        >,
    ) {
        unsafe { bffi::SSL_CTX_set_alpn_select_cb(self.as_ptr(), cb, ptr::null_mut()) }
    }

    fn set_server_name_cb(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(
                ssl: *mut bffi::SSL,
                out_alert: *mut c_int,
                arg: *mut c_void,
            ) -> c_int,
        >,
    ) {
        // The function always returns 1.
        unsafe {
            let _ = bffi::SSL_CTX_set_tlsext_servername_callback(self.as_ptr(), cb);
        }
    }

    fn set_select_certificate_cb(
        &mut self,
        cb: Option<
            unsafe extern "C" fn(
                arg1: *const bffi::SSL_CLIENT_HELLO,
            ) -> bffi::ssl_select_cert_result_t,
        >,
    ) {
        unsafe { bffi::SSL_CTX_set_select_certificate_cb(self.as_ptr(), cb) }
    }
}

/// Provides additional methods to [Ssl] needed for QUIC.
pub trait QuicSsl {
    fn set_connect_state(&mut self);
    fn set_accept_state(&mut self);
    fn state_string(&self) -> &'static str;
    fn set_quic_transport_params(&mut self, params: &[u8]) -> BoringResult;
    fn get_peer_quic_transport_params(&self) -> Option<&[u8]>;
    fn get_error(&self, raw: c_int) -> SslError;
    fn is_handshaking(&self) -> bool;
    fn do_handshake(&mut self) -> SslError;
    fn provide_quic_data(&mut self, level: Level, data: &[u8]) -> SslError;
    fn quic_max_handshake_flight_len(&self, level: Level) -> usize;
    fn quic_read_level(&self) -> Level;
    fn quic_write_level(&self) -> Level;
    fn process_post_handshake(&mut self) -> SslError;
    fn set_verify_hostname(&mut self, domain: &str) -> BoringResult;
    fn export_keyring_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> BoringResult;

    fn in_early_data(&self) -> bool;
    fn early_data_accepted(&self) -> bool;
    fn set_quic_method(&mut self, method: &bffi::SSL_QUIC_METHOD) -> BoringResult;
    fn set_quic_early_data_context(&mut self, value: &[u8]) -> BoringResult;
    fn get_early_data_reason(&self) -> bffi::ssl_early_data_reason_t;
    fn early_data_reason_string(reason: bffi::ssl_early_data_reason_t) -> &'static str;
    fn reset_early_rejected_data(&mut self);
    fn set_quic_use_legacy_codepoint(&mut self, use_legacy: bool);
}

/// Parses a server name that is an IP literal, bracketed or not (`::1` or `[::1]`).
pub(crate) fn parse_ip(server_name: &str) -> Option<std::net::IpAddr> {
    let name = server_name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(server_name);
    name.parse().ok()
}

impl QuicSsl for Ssl {
    fn set_connect_state(&mut self) {
        unsafe { bffi::SSL_set_connect_state(self.as_ptr()) }
    }

    fn set_accept_state(&mut self) {
        unsafe { bffi::SSL_set_accept_state(self.as_ptr()) }
    }

    fn state_string(&self) -> &'static str {
        unsafe { ssl_state_string(self.as_ptr()) }
    }

    fn set_quic_transport_params(&mut self, params: &[u8]) -> BoringResult {
        unsafe {
            br(bffi::SSL_set_quic_transport_params(
                self.as_ptr(),
                params.as_ptr(),
                params.len(),
            ))
        }
    }

    fn get_peer_quic_transport_params(&self) -> Option<&[u8]> {
        peer_quic_transport_params(self)
    }

    #[inline]
    fn get_error(&self, raw: c_int) -> SslError {
        unsafe { SslError(bffi::SSL_get_error(self.as_ptr(), raw)) }
    }

    #[inline]
    fn is_handshaking(&self) -> bool {
        unsafe { bffi::SSL_in_init(self.as_ptr()) == 1 }
    }

    #[inline]
    fn do_handshake(&mut self) -> SslError {
        self.get_error(unsafe { bffi::SSL_do_handshake(self.as_ptr()) })
    }

    #[inline]
    fn provide_quic_data(&mut self, level: Level, plaintext: &[u8]) -> SslError {
        unsafe {
            self.get_error(bffi::SSL_provide_quic_data(
                self.as_ptr(),
                level.into(),
                plaintext.as_ptr(),
                plaintext.len(),
            ))
        }
    }

    #[inline]
    fn quic_max_handshake_flight_len(&self, level: Level) -> usize {
        unsafe { bffi::SSL_quic_max_handshake_flight_len(self.as_ptr(), level.into()) }
    }

    #[inline]
    fn quic_read_level(&self) -> Level {
        unsafe { bffi::SSL_quic_read_level(self.as_ptr()).into() }
    }

    #[inline]
    fn quic_write_level(&self) -> Level {
        unsafe { bffi::SSL_quic_write_level(self.as_ptr()).into() }
    }

    #[inline]
    fn process_post_handshake(&mut self) -> SslError {
        self.get_error(unsafe { bffi::SSL_process_quic_post_handshake(self.as_ptr()) })
    }

    fn set_verify_hostname(&mut self, domain: &str) -> BoringResult {
        let param = self.param_mut();
        param.set_hostflags(btls::x509::verify::X509CheckFlags::NO_PARTIAL_WILDCARDS);
        match parse_ip(domain) {
            Some(ip) => param.set_ip(ip)?,
            None => param.set_host(domain)?,
        }
        Ok(())
    }

    #[inline]
    fn export_keyring_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> BoringResult {
        unsafe {
            br(bffi::SSL_export_keying_material(
                self.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr() as *const c_char,
                label.len(),
                context.as_ptr(),
                context.len(),
                // QUIC is TLS 1.3 only, where no context and an empty
                // context are the same (RFC 8446, section 7.5), so the
                // context is always used.
                1,
            ))
        }
    }

    #[inline]
    fn in_early_data(&self) -> bool {
        unsafe { bffi::SSL_in_early_data(self.as_ptr()) == 1 }
    }

    #[inline]
    fn early_data_accepted(&self) -> bool {
        unsafe { bffi::SSL_early_data_accepted(self.as_ptr()) == 1 }
    }

    fn set_quic_method(&mut self, method: &bffi::SSL_QUIC_METHOD) -> BoringResult {
        unsafe { br(bffi::SSL_set_quic_method(self.as_ptr(), method)) }
    }

    fn set_quic_early_data_context(&mut self, value: &[u8]) -> BoringResult {
        unsafe {
            br(bffi::SSL_set_quic_early_data_context(
                self.as_ptr(),
                value.as_ptr(),
                value.len(),
            ))
        }
    }

    fn get_early_data_reason(&self) -> bffi::ssl_early_data_reason_t {
        unsafe { bffi::SSL_get_early_data_reason(self.as_ptr()) }
    }

    fn early_data_reason_string(reason: bffi::ssl_early_data_reason_t) -> &'static str {
        unsafe {
            bffi::SSL_early_data_reason_string(reason)
                .as_ref()
                .map_or("unknown", |reason| {
                    CStr::from_ptr(reason).to_str().unwrap_or("unknown")
                })
        }
    }

    #[inline]
    fn reset_early_rejected_data(&mut self) {
        unsafe { bffi::SSL_reset_early_data_reject(self.as_ptr()) }
    }

    fn set_quic_use_legacy_codepoint(&mut self, use_legacy: bool) {
        unsafe { bffi::SSL_set_quic_use_legacy_codepoint(self.as_ptr(), use_legacy as _) }
    }
}

pub trait QuicSslSession {
    fn early_data_capable(&self) -> bool;
    fn copy_without_early_data(&mut self) -> SslSession;
    fn encode<W: BufMut>(&self, out: &mut W) -> BoringResult;
    fn decode<R: Buf>(ctx: &SslContextRef, r: &mut R) -> StdResult<SslSession, ErrorStack>;
}

impl QuicSslSession for SslSession {
    fn early_data_capable(&self) -> bool {
        unsafe { bffi::SSL_SESSION_early_data_capable(self.as_ptr()) == 1 }
    }

    fn copy_without_early_data(&mut self) -> SslSession {
        unsafe {
            let ptr = bffi::SSL_SESSION_copy_without_early_data(self.as_ptr());
            assert!(
                !ptr.is_null(),
                "SSL_SESSION_copy_without_early_data returned null"
            );
            SslSession::from_ptr(ptr)
        }
    }

    fn encode<W: BufMut>(&self, out: &mut W) -> BoringResult {
        unsafe {
            let mut buf: *mut u8 = ptr::null_mut();
            let mut len = 0usize;
            br(bffi::SSL_SESSION_to_bytes(
                self.as_ptr(),
                &mut buf,
                &mut len,
            ))?;
            let ok = match raw_slice(buf, len) {
                Some(bytes) => {
                    if !bytes.is_empty() {
                        out.put_slice(bytes);
                    }
                    true
                }
                None => false,
            };
            bffi::OPENSSL_free(buf as _);
            if !ok {
                return Err(ErrorStack::get());
            }
            Ok(())
        }
    }

    fn decode<R: Buf>(ctx: &SslContextRef, r: &mut R) -> StdResult<SslSession, ErrorStack> {
        unsafe {
            let in_len = r.remaining();
            let in_ = r.chunk();
            bffi::SSL_SESSION_from_bytes(in_.as_ptr(), in_len, ctx.as_ptr())
                .as_mut()
                .map_or_else(
                    || Err(ErrorStack::get()),
                    |session| Ok(SslSession::from_ptr(session)),
                )
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Level {
    Initial = 0,
    EarlyData = 1,
    Handshake = 2,
    Application = 3,
}

impl Level {
    pub const NUM_LEVELS: usize = 4;

    pub fn next(&self) -> Self {
        match self {
            Level::Initial => Level::Handshake,
            Level::EarlyData => Level::Handshake,
            _ => Level::Application,
        }
    }

    #[inline]
    pub(crate) fn from_raw(value: bffi::ssl_encryption_level_t) -> Option<Self> {
        match value {
            bffi::ssl_encryption_level_t::ssl_encryption_initial => Some(Self::Initial),
            bffi::ssl_encryption_level_t::ssl_encryption_early_data => Some(Self::EarlyData),
            bffi::ssl_encryption_level_t::ssl_encryption_handshake => Some(Self::Handshake),
            bffi::ssl_encryption_level_t::ssl_encryption_application => Some(Self::Application),
            _ => None,
        }
    }
}

impl From<bffi::ssl_encryption_level_t> for Level {
    fn from(value: bffi::ssl_encryption_level_t) -> Self {
        Self::from_raw(value).expect("unknown BoringSSL encryption level")
    }
}

impl From<Level> for bffi::ssl_encryption_level_t {
    fn from(value: Level) -> Self {
        match value {
            Level::Initial => bffi::ssl_encryption_level_t::ssl_encryption_initial,
            Level::EarlyData => bffi::ssl_encryption_level_t::ssl_encryption_early_data,
            Level::Handshake => bffi::ssl_encryption_level_t::ssl_encryption_handshake,
            Level::Application => bffi::ssl_encryption_level_t::ssl_encryption_application,
        }
    }
}

#[derive(Copy, Clone)]
pub struct SslError(c_int);

impl SslError {
    #[inline]
    pub fn value(&self) -> c_int {
        self.0
    }

    #[inline]
    pub fn is_none(&self) -> bool {
        self.0 == bffi::SSL_ERROR_NONE
    }

    #[inline]
    pub fn get_description(&self) -> &'static str {
        unsafe {
            bffi::SSL_error_description(self.0)
                .as_ref()
                .map_or("unknown", |desc| {
                    CStr::from_ptr(desc).to_str().unwrap_or("unknown")
                })
        }
    }
}

impl Display for SslError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "SSL_ERROR[{}]: {}", self.0, self.get_description())
    }
}

#[cfg(test)]
mod test {
    use super::{parse_ip, raw_slice};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;

    #[test]
    fn parse_ip_literals() {
        assert_eq!(parse_ip("127.0.0.1"), Some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(parse_ip("::1"), Some(Ipv6Addr::LOCALHOST.into()));
        assert_eq!(parse_ip("[::1]"), Some(Ipv6Addr::LOCALHOST.into()));
        assert_eq!(parse_ip("example.com"), None);
        assert_eq!(parse_ip("1.2.3.4.example"), None);
        assert_eq!(parse_ip("[example.com]"), None);
    }

    #[test]
    fn raw_slice_guards_null_and_zero_length() {
        unsafe {
            assert_eq!(raw_slice(ptr::null(), 0), Some(&[][..]));
            assert_eq!(raw_slice(ptr::null(), 4), None);
            let bytes = [1u8, 2, 3];
            assert_eq!(raw_slice(bytes.as_ptr(), 0), Some(&[][..]));
            assert_eq!(raw_slice(bytes.as_ptr(), bytes.len()), Some(&bytes[..]));
        }
    }
}
