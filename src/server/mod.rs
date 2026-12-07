use crate::alpn::AlpnProtocols;
use crate::bffi_ext::{raw_slice, QuicSsl};
use crate::error::Result;
use crate::secret::Secrets;
use crate::session_state::{
    callback_state, ServerCallbacks, SessionState, SideCallbacks, QUIC_METHOD,
};
use crate::version::QuicVersion;
use crate::{retry, QuicSslContext};
use btls::ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslVersion};
use btls_sys as bffi;
use bytes::{Bytes, BytesMut};
use quinn_proto::{
    crypto, transport_parameters::TransportParameters, ConnectionId, Side, TransportError,
    TransportErrorCode,
};
use std::any::Any;
use std::ffi::{c_int, c_uint, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::result::Result as StdResult;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::warn;

/// Configuration for a server-side QUIC. Wraps around a BoringSSL [SslContext].
pub struct Config {
    ctx: SslContext,
    alpn_protocols: AlpnProtocols,
}

impl Config {
    /// Creates a new server configuration with an empty certificate trust store.
    pub fn new() -> Result<Self> {
        let mut builder = SslContextBuilder::new(SslMethod::tls())?;

        // QUIC requires TLS 1.3.
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;

        // We build the context early, since we are not allowed to further mutate the context
        // in start_session.
        let mut ctx = builder.build();

        // Disable verification of the client by default.
        ctx.verify_peer(false);

        // By default, enable early data (used for 0-RTT).
        ctx.enable_early_data(true);

        // Configure default ALPN protocols accepted by the server. QUIC requires ALPN be
        // configured (see https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1).
        ctx.set_alpn_select_cb(Some(Session::alpn_select_callback));

        // Set the callback for receipt of the Server Name Indication (SNI) extension.
        ctx.set_server_name_cb(Some(Session::server_name_callback));

        // Set callbacks for the SessionState.
        ctx.set_quic_method(&QUIC_METHOD)?;
        ctx.set_info_callback(Some(SessionState::info_callback));

        ctx.set_options(bffi::SSL_OP_CIPHER_SERVER_PREFERENCE as u32);

        Ok(Self {
            ctx,
            alpn_protocols: AlpnProtocols::default(),
        })
    }

    /// Returns the underlying [SslContext] backing all created sessions.
    pub fn ctx(&self) -> &SslContext {
        &self.ctx
    }

    /// Returns the underlying [SslContext] backing all created sessions. Wherever possible use
    /// the provided methods to modify settings rather than accessing this directly.
    ///
    /// Care should be taken to avoid overriding required behavior. In particular, this
    /// configuration will set callbacks for QUIC events, alpn selection, server name,
    /// as well as info and key logging.
    pub fn ctx_mut(&mut self) -> &mut SslContext {
        &mut self.ctx
    }

    /// Sets whether or not the peer certificate should be verified. If `true`, any error
    /// during verification will be fatal. If not called, verification of the client is
    /// disabled by default.
    pub fn verify_peer(&mut self, verify: bool) {
        self.ctx.verify_peer(verify)
    }

    /// Sets the ALPN protocols that will be accepted by the server. QUIC requires that
    /// ALPN be used (see <https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1>).
    ///
    /// If this method is not called, the server will default to accepting "h3".
    pub fn set_alpn(&mut self, alpn_protocols: &[Vec<u8>]) -> Result<()> {
        self.alpn_protocols = AlpnProtocols::try_from(alpn_protocols)?;
        Ok(())
    }
}

impl crypto::ServerConfig for Config {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> StdResult<crypto::Keys, crypto::UnsupportedVersion> {
        let version = QuicVersion::parse(version)?;
        let secrets = Secrets::initial(version, dst_cid, Side::Server).unwrap();
        Ok(secrets.keys().unwrap().as_crypto().unwrap())
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        let version = QuicVersion::parse(version).unwrap();
        retry::retry_tag(&version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // quinn only starts a session for a version `initial_keys` accepted, so parsing
        // cannot fail here; if it does, fail the connection rather than the process.
        let version = match QuicVersion::parse(version) {
            Ok(version) => version,
            Err(_) => {
                return Box::new(FailedSession::new(
                    QuicVersion::V1,
                    format!("unsupported QUIC version: {version:#x}"),
                ))
            }
        };
        match Session::new(self, version, params) {
            Ok(session) => session,
            Err(e) => Box::new(FailedSession::new(
                version,
                format!("failed starting TLS session: {e}"),
            )),
        }
    }
}

/// The session handed to quinn when BoringSSL could not start one: [crypto::ServerConfig]
/// has no way to return an error, so the failure surfaces as a [TransportError] when quinn
/// feeds the session the client's first handshake bytes, which closes that connection only.
struct FailedSession {
    version: QuicVersion,
    reason: String,
}

impl FailedSession {
    fn new(version: QuicVersion, reason: String) -> Self {
        warn!("{reason}");
        Self { version, reason }
    }

    fn error(&self) -> TransportError {
        TransportError {
            code: TransportErrorCode::INTERNAL_ERROR,
            frame: None,
            reason: self.reason.clone(),
        }
    }
}

impl crypto::Session for FailedSession {
    fn initial_keys(&self, dcid: &ConnectionId, side: Side) -> crypto::Keys {
        // Initial keys derive from public constants and the connection ID alone.
        let secrets = Secrets::initial(self.version, dcid, side).unwrap();
        secrets.keys().unwrap().as_crypto().unwrap()
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        true
    }

    fn read_handshake(&mut self, _: &[u8]) -> StdResult<bool, TransportError> {
        Err(self.error())
    }

    fn transport_parameters(&self) -> StdResult<Option<TransportParameters>, TransportError> {
        Err(self.error())
    }

    fn write_handshake(&mut self, _: &mut Vec<u8>) -> Option<crypto::Keys> {
        None
    }

    fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
        None
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        retry::is_valid_retry(&self.version, orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        _: &mut [u8],
        _: &[u8],
        _: &[u8],
    ) -> StdResult<(), crypto::ExportKeyingMaterialError> {
        Err(crypto::ExportKeyingMaterialError)
    }
}

/// The [crypto::Session] implementation for BoringSSL.
struct Session {
    state: SessionState,
    handshake_data_sent: bool,
}

impl Session {
    fn new(
        cfg: Arc<Config>,
        version: QuicVersion,
        params: &TransportParameters,
    ) -> Result<Box<Self>> {
        let mut ssl = Ssl::new(&cfg.ctx)?;

        // Configure the TLS extension based on the QUIC version used.
        ssl.set_quic_use_legacy_codepoint(version.uses_legacy_extension());

        // Configure the SSL to be a server.
        ssl.set_accept_state();

        // Set the transport parameters.
        ssl.set_quic_transport_params(&encode_params(params))?;

        // 0-RTT requires an early data context: tickets issued under another context are
        // not accepted for early data.
        ssl.set_quic_early_data_context(b"quinn-boring")?;

        let state = SessionState::new(
            ssl,
            Side::Server,
            version,
            SideCallbacks::Server(ServerCallbacks {
                alpn: cfg.alpn_protocols.clone(),
                handshake_data_available: AtomicBool::new(false),
            }),
        )?;

        Ok(Box::new(Self {
            state,
            handshake_data_sent: false,
        }))
    }
}

// Raw callbacks from BoringSSL.
impl Session {
    extern "C" fn alpn_select_callback(
        ssl: *mut bffi::SSL,
        out: *mut *const u8,
        out_len: *mut u8,
        in_: *const u8,
        in_len: c_uint,
        _: *mut c_void,
    ) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            if out.is_null() || out_len.is_null() {
                return bffi::SSL_TLSEXT_ERR_ALERT_FATAL;
            }
            let Some(protos) = (unsafe { raw_slice(in_, in_len as usize) }) else {
                return bffi::SSL_TLSEXT_ERR_ALERT_FATAL;
            };
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return bffi::SSL_TLSEXT_ERR_ALERT_FATAL;
            };
            let Some(server) = cb.server() else {
                return bffi::SSL_TLSEXT_ERR_ALERT_FATAL;
            };

            // Indicate that we now have handshake data available.
            server
                .handshake_data_available
                .store(true, Ordering::Release);

            match server.alpn.select(protos) {
                Ok(proto) => {
                    let Ok(len) = u8::try_from(proto.len()) else {
                        return bffi::SSL_TLSEXT_ERR_ALERT_FATAL;
                    };
                    if len == 0 {
                        return bffi::SSL_TLSEXT_ERR_ALERT_FATAL;
                    }
                    unsafe {
                        *out = proto.as_ptr();
                        *out_len = len;
                    }
                    bffi::SSL_TLSEXT_ERR_OK
                }
                Err(_) => bffi::SSL_TLSEXT_ERR_ALERT_FATAL,
            }
        }))
        .unwrap_or(bffi::SSL_TLSEXT_ERR_ALERT_FATAL)
    }

    extern "C" fn server_name_callback(
        ssl: *mut bffi::SSL,
        out_alert: *mut c_int,
        _: *mut c_void,
    ) -> c_int {
        let res = catch_unwind(AssertUnwindSafe(|| {
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return Err(());
            };
            let Some(server) = cb.server() else {
                return Err(());
            };

            // Indicate that we now have handshake data available.
            server
                .handshake_data_available
                .store(true, Ordering::Release);

            // SSL_TLSEXT_ERR_OK causes the server_name extension to be acked in
            // ServerHello.
            Ok(bffi::SSL_TLSEXT_ERR_OK)
        }));

        match res {
            Ok(Ok(code)) => code,
            Ok(Err(())) | Err(_) => {
                if !out_alert.is_null() {
                    unsafe {
                        *out_alert = bffi::SSL_AD_INTERNAL_ERROR;
                    }
                }
                bffi::SSL_TLSEXT_ERR_ALERT_FATAL
            }
        }
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dcid: &ConnectionId, side: Side) -> crypto::Keys {
        self.state.initial_keys(dcid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.state.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.state.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        self.state.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.state.is_handshaking()
    }

    fn read_handshake(&mut self, plaintext: &[u8]) -> StdResult<bool, TransportError> {
        self.state.read_handshake(plaintext)?;

        let mut keys_updated = self.state.keys_updated();

        // Only indicate that handshake data is available once.
        if !self.handshake_data_sent && self.state.callbacks.server_handshake_data_available() {
            self.handshake_data_sent = true;
            keys_updated = true;
        }

        Ok(keys_updated)
    }

    fn transport_parameters(&self) -> StdResult<Option<TransportParameters>, TransportError> {
        self.state.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
        self.state.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
        self.state.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.state.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> StdResult<(), crypto::ExportKeyingMaterialError> {
        self.state.export_keying_material(output, label, context)
    }
}

fn encode_params(params: &TransportParameters) -> Bytes {
    let mut out = BytesMut::with_capacity(128);
    params.write(&mut out);
    out.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::crypto::Session as _;
    use std::ptr;

    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    #[test]
    fn server_session_is_send_sync_static_and_peer_identity_is_none() {
        assert_send_sync_static::<Session>();
        assert_send_sync_static::<FailedSession>();
        let cfg = Arc::new(Config::new().unwrap());
        let params = TransportParameters::read(
            Side::Server,
            &mut std::io::Cursor::new(&[0x04, 0x04, 0x80, 0x01, 0x00, 0x00]),
        )
        .unwrap();
        let session = Session::new(cfg, QuicVersion::V1, &params).unwrap();
        assert!(session.peer_identity().is_none());
    }

    #[test]
    fn server_set_alpn_validates_item_lengths() {
        let mut cfg = Config::new().unwrap();
        assert!(cfg.set_alpn(&[vec![]]).is_err());
        assert!(cfg.set_alpn(&[vec![b'a'; 256]]).is_err());
        assert!(cfg.set_alpn(&[vec![b'h'], vec![b'z'; 255]]).is_ok());
    }

    #[test]
    fn tlsext_callbacks_return_alert_fatal_on_failure() {
        let mut out: *const u8 = ptr::null();
        let mut out_len: u8 = 0;
        let rc = Session::alpn_select_callback(
            ptr::null_mut(),
            &mut out,
            &mut out_len,
            ptr::null(),
            0,
            ptr::null_mut(),
        );
        assert_eq!(rc, bffi::SSL_TLSEXT_ERR_ALERT_FATAL);
        assert_ne!(rc, bffi::SSL_TLSEXT_ERR_OK);

        let mut alert: c_int = 0;
        let rc = Session::server_name_callback(ptr::null_mut(), &mut alert, ptr::null_mut());
        assert_eq!(rc, bffi::SSL_TLSEXT_ERR_ALERT_FATAL);
        assert_eq!(alert, bffi::SSL_AD_INTERNAL_ERROR);
    }
}
