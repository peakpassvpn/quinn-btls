use crate::alpn::AlpnProtocols;
use crate::bffi_ext::{parse_ip, peer_quic_transport_params, QuicSslContext};
use crate::error::Result;
use crate::session_state::{
    callback_state, ClientCallbacks, SessionState, SideCallbacks, QUIC_METHOD,
};
use crate::version::QuicVersion;
use crate::{Entry, QuicSsl, QuicSslSession, SessionCache, SimpleCache};
use btls::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslRef, SslSession, SslSessionRef, SslVersion,
};
use btls_sys as bffi;
use bytes::{Bytes, BytesMut};
use foreign_types_shared::ForeignTypeRef;
use quinn_proto::{
    crypto, transport_parameters::TransportParameters, ConnectError, ConnectionId, Side,
    TransportError,
};
use std::any::Any;
use std::ffi::c_int;
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::result::Result as StdResult;
use std::sync::Arc;
use tracing::{trace, warn};

/// Configuration for a client-side QUIC. Wraps around a BoringSSL [SslContext].
///
/// A clone shares the [SslContext] and the [SessionCache] with the original: what
/// [Config::ctx_mut] changes on one, it changes on both. Its ECH configs are its own.
#[derive(Clone)]
pub struct Config {
    ctx: SslContext,
    session_cache: Arc<dyn SessionCache>,
    ech_config_list: Option<Bytes>,
}

impl Config {
    /// Creates a new client configuration with an empty certificate trust store.
    ///
    /// Server verification is enabled by default; callers must populate trusted roots
    /// (for example via [`QuicSslContext::cert_store_mut`]) or explicitly disable peer
    /// verification via [`Self::verify_peer`].
    pub fn new() -> Result<Self> {
        let mut builder = SslContextBuilder::new(SslMethod::tls())?;

        // QUIC requires TLS 1.3.
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;

        // We build the context early, since we are not allowed to further mutate the context
        // in start_session.
        let mut ctx = builder.build();

        // By default, enable early data (used for 0-RTT).
        ctx.enable_early_data(true);

        // Set the default ALPN protocols offered by the client. QUIC requires ALPN be configured
        // (see <https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1>).
        ctx.set_alpn_protos(&AlpnProtocols::default().encode()?)?;

        // Configure session caching.
        ctx.set_session_cache_mode(bffi::SSL_SESS_CACHE_CLIENT | bffi::SSL_SESS_CACHE_NO_INTERNAL);
        ctx.set_new_session_callback(Some(Session::new_session_callback));

        // Set callbacks for the SessionState.
        ctx.set_quic_method(&QUIC_METHOD)?;
        ctx.set_info_callback(Some(SessionState::info_callback));

        // For clients, verification of the server is on by default.
        ctx.verify_peer(true);

        Ok(Self {
            ctx,
            session_cache: Arc::new(SimpleCache::new(256)),
            ech_config_list: None,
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
    /// during verification will be fatal. If not called, verification of the server is
    /// enabled by default.
    pub fn verify_peer(&mut self, verify: bool) {
        self.ctx.verify_peer(verify)
    }

    /// Gets the [SessionCache] used to cache all client sessions.
    pub fn get_session_cache(&self) -> Arc<dyn SessionCache> {
        self.session_cache.clone()
    }

    /// Sets the [SessionCache] to be shared by all created client sessions.
    pub fn set_session_cache(&mut self, session_cache: Arc<dyn SessionCache>) {
        self.session_cache = session_cache;
    }

    /// Sets the serialized ECHConfigList that the sessions offer ECH with, or none to offer
    /// none. A list BoringSSL cannot take is an error here, not when a session starts.
    ///
    /// If the server rejects ECH, the handshake fails: the ECHConfigList the server sent to
    /// retry with, if any, is in the error's reason as `[ECH_RETRY:<hex>]`.
    pub fn set_ech_config_list(&mut self, ech_config_list: Option<&[u8]>) -> Result<()> {
        if let Some(list) = ech_config_list {
            Ssl::new(&self.ctx)?.set_ech_config_list(list)?;
        }
        self.ech_config_list = ech_config_list.map(Bytes::copy_from_slice);
        Ok(())
    }

    /// Sets the ALPN protocols supported by the client. QUIC requires that
    /// ALPN be used (see <https://www.rfc-editor.org/rfc/rfc9001.html#section-8.1>).
    /// By default, the client will offer "h3".
    pub fn set_alpn(&mut self, alpn_protocols: &[Vec<u8>]) -> Result<()> {
        self.ctx
            .set_alpn_protos(&AlpnProtocols::try_from(alpn_protocols)?.encode()?)?;
        Ok(())
    }
}

impl crypto::ClientConfig for Config {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> StdResult<Box<dyn crypto::Session>, ConnectError> {
        let version = QuicVersion::parse(version).map_err(|_| ConnectError::UnsupportedVersion)?;

        Ok(Session::new(self, version, server_name, params)?)
    }
}

/// The [crypto::Session] implementation for BoringSSL.
struct Session {
    state: SessionState,
    zero_rtt_peer_params: Option<TransportParameters>,
    handshake_data_available: bool,
    handshake_data_sent: bool,
}

impl Session {
    fn new(
        cfg: Arc<Config>,
        version: QuicVersion,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<Self>> {
        let session_cache = cfg.session_cache.clone();
        let mut ssl = Ssl::new(&cfg.ctx)?;

        // Configure the TLS extension based on the QUIC version used.
        ssl.set_quic_use_legacy_codepoint(version.uses_legacy_extension());

        // Configure the SSL to be a client.
        ssl.set_connect_state();

        // Configure verification for the server hostname.
        ssl.set_verify_hostname(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;

        // Set the SNI hostname. RFC 6066 section 3 forbids IP literals in SNI, so an IP
        // server name is only used to verify the certificate's IP SANs above.
        if parse_ip(server_name).is_none() {
            ssl.set_hostname(server_name)
                .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?;
        }

        // Offer ECH: the ClientHello above becomes the inner one, encrypted in an outer one
        // that names the ECHConfig's public name.
        if let Some(list) = &cfg.ech_config_list {
            ssl.set_ech_config_list(list)
                .map_err(|_| ConnectError::EndpointStopping)?;
        }

        // Set the transport parameters.
        ssl.set_quic_transport_params(&encode_params(params))
            .map_err(|_| ConnectError::EndpointStopping)?;

        let server_name_bytes = Bytes::copy_from_slice(server_name.as_bytes());

        // If we have a cached session, use it.
        let mut zero_rtt_peer_params = None;
        if let Some(entry) = session_cache.get(server_name_bytes.clone()) {
            match Entry::decode(ssl.ssl_context(), entry) {
                Ok(entry) => {
                    zero_rtt_peer_params = Some(entry.params);
                    match unsafe { ssl.set_session(entry.session.as_ref()) } {
                        Ok(()) => {
                            trace!("attempting resumption (0-RTT) for server: {}.", server_name);
                        }
                        Err(e) => {
                            warn!(
                                "failed setting cached session for server {}: {:?}",
                                server_name, e
                            )
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "failed decoding session entry for server {}: {:?}",
                        server_name, e
                    )
                }
            }
        } else {
            trace!(
                "no cached session found for server: {}. Will continue with 1-RTT.",
                server_name
            );
        }

        let state = SessionState::new(
            ssl,
            Side::Client,
            version,
            SideCallbacks::Client(ClientCallbacks {
                server_name: server_name_bytes,
                session_cache,
            }),
        )?;

        let mut session = Box::new(Self {
            state,
            zero_rtt_peer_params,
            handshake_data_available: false,
            handshake_data_sent: false,
        });

        // Start the handshake in order to emit the Client Hello on the first
        // call to write_handshake.
        session.state.advance_handshake()?;

        Ok(session)
    }

    /// Handler for the rejection of a 0-RTT attempt. Will continue with 1-RTT.
    fn on_zero_rtt_rejected(&mut self) {
        trace!(
            "0-RTT handshake attempted but was rejected by the server: {}",
            Ssl::early_data_reason_string(self.state.ssl.get_early_data_reason())
        );

        self.zero_rtt_peer_params = None;

        // Remove the failed cache entry.
        if let Some(client) = self.state.callbacks.client() {
            client.session_cache.remove(client.server_name.clone());
        }

        // Now retry advancing the handshake, this time in 1-RTT mode.
        if let Err(e) = self.state.advance_handshake() {
            warn!("failed advancing 1-RTT handshake: {:?}", e)
        }
    }

    /// Client-side only callback from BoringSSL to allow caching of a new session.
    fn on_new_session(client: &ClientCallbacks, session: SslSession, peer_params: Option<&[u8]>) {
        if !session.early_data_capable() {
            warn!("failed caching session: not early data capable");
            return;
        }

        // Get the server transport parameters.
        let params = match peer_params {
            Some(params) => {
                match TransportParameters::read(Side::Client, &mut Cursor::new(params)) {
                    Ok(params) => params,
                    Err(e) => {
                        warn!("failed parsing server transport parameters: {:?}", e);
                        return;
                    }
                }
            }
            None => {
                warn!("failed caching session: server transport parameters are not available");
                return;
            }
        };

        // Encode the session cache entry, including both the session and the server params.
        let entry = Entry { session, params };
        match entry.encode() {
            Ok(value) => {
                // Cache the session.
                client.session_cache.put(client.server_name.clone(), value)
            }
            Err(e) => {
                warn!("failed caching session: unable to encode entry: {:?}", e);
            }
        }
    }

    /// Raw callback from BoringSSL.
    extern "C" fn new_session_callback(
        ssl: *mut bffi::SSL,
        session: *mut bffi::SSL_SESSION,
    ) -> c_int {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if ssl.is_null() || session.is_null() {
                return;
            }
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return;
            };
            let Some(client) = cb.client() else {
                return;
            };
            let owned_session = unsafe { SslSessionRef::from_ptr(session) }.to_owned();
            let ssl_ref = unsafe { SslRef::from_ptr(ssl) };
            let peer_params = peer_quic_transport_params(ssl_ref);
            Self::on_new_session(client, owned_session, peer_params);
        }));

        // Always return 0 so BoringSSL frees its own reference; `to_owned()`
        // incremented the reference count for `owned_session`.
        0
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
        Some(self.state.ssl.early_data_accepted())
    }

    fn is_handshaking(&self) -> bool {
        self.state.is_handshaking()
    }

    fn read_handshake(&mut self, plaintext: &[u8]) -> StdResult<bool, TransportError> {
        self.state.read_handshake(plaintext)?;

        if self.state.early_data_rejected {
            self.on_zero_rtt_rejected();
        }

        let mut keys_updated = self.state.keys_updated();

        // Only indicate that handshake data is available once.
        // On the client side there is no ALPN callback, so we need to manually check
        // if the ALPN protocol has been selected.
        if !self.handshake_data_sent {
            if self.state.ssl.selected_alpn_protocol().is_some() {
                self.handshake_data_available = true;
            }

            if self.handshake_data_available {
                self.handshake_data_sent = true;
                keys_updated = true;
            }
        }

        Ok(keys_updated)
    }

    fn transport_parameters(&self) -> StdResult<Option<TransportParameters>, TransportError> {
        match self.state.transport_parameters()? {
            Some(params) => Ok(Some(params)),
            None => {
                if self.state.ssl.in_early_data() {
                    Ok(self.zero_rtt_peer_params)
                } else {
                    Ok(None)
                }
            }
        }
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
    fn client_session_is_send_sync_static_and_peer_identity_is_none() {
        assert_send_sync_static::<Session>();
        let cfg = Arc::new(Config::new().unwrap());
        let params = TransportParameters::read(
            Side::Server,
            &mut Cursor::new(&[0x04, 0x04, 0x80, 0x01, 0x00, 0x00]),
        )
        .unwrap();
        let session = Session::new(cfg, QuicVersion::V1, "example.com", &params).unwrap();
        assert!(session.peer_identity().is_none());
    }

    #[test]
    fn client_set_alpn_validates_item_lengths() {
        let mut cfg = Config::new().unwrap();
        assert!(cfg.set_alpn(&[vec![]]).is_err());
        assert!(cfg.set_alpn(&[vec![b'a'; 256]]).is_err());
        assert!(cfg.set_alpn(&[vec![b'h'], vec![b'z'; 255]]).is_ok());
    }

    #[test]
    fn new_session_callback_returns_zero_on_null() {
        assert_eq!(
            Session::new_session_callback(ptr::null_mut(), ptr::null_mut()),
            0
        );
    }
}
