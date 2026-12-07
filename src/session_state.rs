use crate::alert::Alert;
use crate::alpn::AlpnProtocols;
use crate::bffi_ext::{raw_slice, ssl_state_string};
use crate::error::{map_cb_result, Result};
use crate::secret::{Secret, Secrets, SecretsBuilder};
use crate::suite::CipherSuite;
use crate::{retry, Error, HandshakeData, Level, QuicSsl, QuicVersion, SessionCache, SslError};
use btls::error::ErrorStack;
use btls::ex_data::Index;
use btls::ssl::{NameType, Ssl, SslRef};
use btls_sys as bffi;
use bytes::{Buf, Bytes, BytesMut};
use foreign_types_shared::ForeignTypeRef;
use quinn_proto::{
    crypto, transport_parameters::TransportParameters, ConnectionId, Side, TransportError,
    TransportErrorCode,
};
use std::any::Any;
use std::ffi::c_int;
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::result::Result as StdResult;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use tracing::{error, trace, warn};

pub(crate) static QUIC_METHOD: bffi::SSL_QUIC_METHOD = bffi::SSL_QUIC_METHOD {
    set_read_secret: Some(SessionState::set_read_secret_callback),
    set_write_secret: Some(SessionState::set_write_secret_callback),
    add_handshake_data: Some(SessionState::add_handshake_data_callback),
    flush_flight: Some(SessionState::flush_flight_callback),
    send_alert: Some(SessionState::send_alert_callback),
};

static CALLBACK_INDEX: LazyLock<Index<Ssl, Arc<CallbackState>>> = LazyLock::new(|| {
    Ssl::new_ex_index::<Arc<CallbackState>>().expect("failed allocating SSL ex_data index")
});

#[inline]
pub(crate) unsafe fn callback_state(ssl: *const bffi::SSL) -> Option<Arc<CallbackState>> {
    if ssl.is_null() {
        return None;
    }
    let ssl_ref = unsafe { SslRef::from_ptr(ssl as *mut bffi::SSL) };
    ssl_ref.ex_data(*CALLBACK_INDEX).cloned()
}

pub(crate) struct ClientCallbacks {
    pub(crate) server_name: Bytes,
    pub(crate) session_cache: Arc<dyn SessionCache>,
}

pub(crate) struct ServerCallbacks {
    pub(crate) alpn: AlpnProtocols,
    pub(crate) handshake_data_available: AtomicBool,
}

pub(crate) enum SideCallbacks {
    Client(ClientCallbacks),
    Server(ServerCallbacks),
}

pub(crate) struct CallbackState {
    pub(crate) side: SideCallbacks,
    shared: Mutex<Shared>,
}

impl CallbackState {
    #[inline]
    pub(crate) fn client(&self) -> Option<&ClientCallbacks> {
        match &self.side {
            SideCallbacks::Client(client) => Some(client),
            SideCallbacks::Server(_) => None,
        }
    }

    #[inline]
    pub(crate) fn server(&self) -> Option<&ServerCallbacks> {
        match &self.side {
            SideCallbacks::Server(server) => Some(server),
            SideCallbacks::Client(_) => None,
        }
    }

    #[inline]
    pub(crate) fn server_handshake_data_available(&self) -> bool {
        self.server()
            .is_some_and(|s| s.handshake_data_available.load(Ordering::Acquire))
    }

    #[inline]
    fn lock_shared(&self) -> Result<MutexGuard<'_, Shared>> {
        self.shared
            .lock()
            .map_err(|_| Error::other("QUIC callback state mutex poisoned".into()))
    }

    #[inline]
    fn lock_shared_transport(&self) -> StdResult<MutexGuard<'_, Shared>, TransportError> {
        self.shared.lock().map_err(|_| TransportError {
            code: TransportErrorCode::INTERNAL_ERROR,
            frame: None,
            reason: "TLS callback state poisoned".into(),
        })
    }
}

struct Shared {
    alert: Option<Alert>,
    /// Whether the server rejected ECH, the one case in which BoringSSL
    /// allows asking for its retry configs.
    ech_rejected: bool,
    keys_updated: bool,
    read_level: Level,
    write_level: Level,
    levels: [LevelState; Level::NUM_LEVELS],
}

impl Shared {
    #[inline]
    fn level_state(&self, level: Level) -> &LevelState {
        &self.levels[level as usize]
    }

    #[inline]
    fn level_state_mut(&mut self, level: Level) -> &mut LevelState {
        &mut self.levels[level as usize]
    }

    /// Callback from BoringSSL that configures the read secret and cipher suite for the given
    /// encryption level. If an error is returned, the handshake is terminated with an error.
    /// This function will be called at most once per encryption level.
    #[inline]
    fn on_set_read_secret(
        &mut self,
        level: Level,
        suite: &'static CipherSuite,
        secret: Secret,
    ) -> Result<()> {
        let builder = &mut self.level_state_mut(level).builder;
        builder.set_suite(suite)?;
        builder.set_remote_secret(secret)?;

        // Advance the currently active read level.
        self.read_level = level;

        // Indicate that the next call to write_handshake should generate new keys.
        self.keys_updated = true;
        Ok(())
    }

    /// Callback from BoringSSL that configures the write secret and cipher suite for the given
    /// encryption level. If an error is returned, the handshake is terminated with an error.
    /// This function will be called at most once per encryption level.
    #[inline]
    fn on_set_write_secret(
        &mut self,
        level: Level,
        suite: &'static CipherSuite,
        secret: Secret,
    ) -> Result<()> {
        let builder = &mut self.level_state_mut(level).builder;
        builder.set_suite(suite)?;
        builder.set_local_secret(secret)?;
        Ok(())
    }

    /// Callback from BoringSSL that adds handshake data to the current flight at the given
    /// encryption level. If an error is returned, the handshake is terminated with an error.
    #[inline]
    fn on_add_handshake_data(&mut self, level: Level, data: &[u8]) -> Result<()> {
        if level < self.write_level {
            return Err(Error::other(format!(
                "add_handshake_data for previous write level {level:?}"
            )));
        }

        // Make sure we don't exceed the buffer capacity for the level.
        let state = self.level_state_mut(level);
        if state.write_buffer.len().saturating_add(data.len()) > state.write_buffer.capacity() {
            return Err(Error::other(format!(
                "add_handshake_data exceeded buffer capacity for level {level:?}"
            )));
        }

        // Add the message to the level.
        state.write_buffer.extend_from_slice(data);
        Ok(())
    }

    /// Callback from BoringSSL called when the current flight is complete and should be
    /// written to the transport. Note a flight may contain data at several
    /// encryption levels.
    #[inline]
    fn on_flush_flight(&mut self) -> Result<()> {
        Ok(())
    }

    /// Callback from BoringSSL that records a fatal alert at the specified encryption level.
    #[inline]
    fn on_send_alert(&mut self, _: Level, alert: Alert) -> Result<()> {
        if alert.is_ech_required() {
            self.ech_rejected = true;
        }
        self.alert = Some(alert);
        Ok(())
    }
}

pub(crate) struct SessionState {
    pub(crate) ssl: Ssl,
    pub(crate) callbacks: Arc<CallbackState>,
    pub(crate) version: QuicVersion,

    /// Indicates that early data was rejected in the last call to [Self::read_handshake].
    pub(crate) early_data_rejected: bool,

    side: Side,
    next_secrets: Option<Secrets>,
    handshaking: bool,
}

impl SessionState {
    pub(crate) fn new(
        mut ssl: Ssl,
        side: Side,
        version: QuicVersion,
        side_callbacks: SideCallbacks,
    ) -> Result<Self> {
        let levels = [
            LevelState::new(version, Level::Initial, &ssl),
            LevelState::new(version, Level::EarlyData, &ssl),
            LevelState::new(version, Level::Handshake, &ssl),
            LevelState::new(version, Level::Application, &ssl),
        ];

        let callbacks = Arc::new(CallbackState {
            side: side_callbacks,
            shared: Mutex::new(Shared {
                alert: None,
                ech_rejected: false,
                keys_updated: false,
                read_level: Level::Initial,
                write_level: Level::Initial,
                levels,
            }),
        });

        ssl.set_ex_data(*CALLBACK_INDEX, Arc::clone(&callbacks));
        if ssl.ex_data(*CALLBACK_INDEX).is_none() {
            return Err(Error::ssl());
        }

        Ok(Self {
            ssl,
            callbacks,
            version,
            side,
            next_secrets: None,
            early_data_rejected: false,
            handshaking: true,
        })
    }

    #[inline]
    pub(crate) fn keys_updated(&self) -> bool {
        self.callbacks
            .shared
            .lock()
            .map(|shared| shared.keys_updated)
            .unwrap_or(false)
    }

    #[inline]
    pub(crate) fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    #[inline]
    pub(crate) fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let sni_name = if self.side.is_server() {
            self.ssl
                .servername(NameType::HOST_NAME)
                .map(|server_name| server_name.to_string())
        } else {
            // Server name does not apply to the client.
            None
        };

        let alpn_protocol = self.ssl.selected_alpn_protocol().map(Vec::from);

        if sni_name.is_none() && alpn_protocol.is_none() {
            None
        } else {
            Some(Box::new(HandshakeData {
                protocol: alpn_protocol,
                server_name: sni_name,
                ech_accepted: self.ssl.ech_accepted(),
            }))
        }
    }

    #[inline]
    pub(crate) fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
        self.next_secrets
            .as_mut()
            .map(|secrets| secrets.next_packet_keys().unwrap().as_crypto().unwrap())
    }

    #[inline]
    pub(crate) fn transport_parameters(
        &self,
    ) -> StdResult<Option<TransportParameters>, TransportError> {
        match self.ssl.get_peer_quic_transport_params() {
            Some(params) => {
                let params = TransportParameters::read(self.side, &mut Cursor::new(params))
                    .map_err(|e| TransportError {
                        code: Alert::handshake_failure().into(),
                        frame: None,
                        reason: format!("failed parsing transport params: {e:?}"),
                    })?;
                Ok(Some(params))
            }
            None => Ok(None),
        }
    }

    #[inline]
    pub(crate) fn read_handshake(&mut self, plaintext: &[u8]) -> StdResult<(), TransportError> {
        let read_level = self.callbacks.lock_shared_transport()?.read_level;
        let ssl_err = self.ssl.provide_quic_data(read_level, plaintext);
        self.check_alert()?;
        self.check_ssl_error(ssl_err)?;

        self.advance_handshake()
    }

    #[inline]
    pub(crate) fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
        let ssl_engine_write_level = self.ssl.quic_write_level();
        let next_secrets_ready = self.next_secrets.is_some();

        let (is_app, secrets) = {
            let Ok(mut shared) = self.callbacks.lock_shared() else {
                return None;
            };

            // Write all available data at the current write level. Data at the
            // application level (the server's NewSessionTicket) waits until the
            // 1-RTT keys have been handed to quinn: until then quinn is still in
            // the Handshake space, would send it there, and then drop it with
            // the Handshake keys, so the client never gets a ticket and never
            // resumes with 0-RTT.
            let write_level = shared.write_level;
            let app_keys_pending = write_level == Level::Application && !next_secrets_ready;
            let write_state = shared.level_state_mut(write_level);
            if !app_keys_pending && write_state.write_buffer.has_remaining() {
                buf.extend_from_slice(&write_state.write_buffer);
                write_state.write_buffer.clear();
            }

            // Advance to the next write level.
            let next_write_level = shared.write_level.next();
            if next_write_level != shared.write_level && next_write_level <= ssl_engine_write_level
            {
                shared.write_level = next_write_level;
                shared.keys_updated = true;
            }

            if !shared.keys_updated {
                return None;
            }
            shared.keys_updated = false;

            if next_secrets_ready {
                // Once we've returned the application secrets, stop sending key updates.
                return None;
            }

            let is_app = shared.write_level == Level::Application;
            let Some(secrets) = shared.level_state(shared.write_level).builder.build() else {
                // Secrets are not buildable yet (likely one side of the secret is missing).
                // Keep keys_updated as true so that the next call to write_handshake will try again.
                shared.keys_updated = true;
                return None;
            };

            (is_app, secrets)
        };

        if is_app {
            // We've transitioned to the application level, we need to set the
            // next (i.e. application) secrets for use from next_1rtt_keys.
            let mut next_app_secrets = secrets;
            next_app_secrets.update().unwrap();
            self.next_secrets = Some(next_app_secrets);
        }

        Some(secrets.keys().unwrap().as_crypto().unwrap())
    }

    #[inline]
    pub(crate) fn is_valid_retry(
        &self,
        orig_dst_cid: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        retry::is_valid_retry(&self.version, orig_dst_cid, header, payload)
    }

    #[inline]
    pub(crate) fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    #[inline]
    pub(crate) fn early_crypto(
        &self,
    ) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        let (version, suite, early_secret) = {
            let shared = self.callbacks.lock_shared().ok()?;
            let builder = &shared.level_state(Level::EarlyData).builder;
            let version = builder.version;
            let suite = builder.suite?;
            let early_secret = match self.side {
                Side::Client => builder.local_secret?,
                Side::Server => builder.remote_secret?,
            };
            (version, suite, early_secret)
        };

        let header_key = early_secret
            .header_key(version, suite)
            .unwrap()
            .as_crypto()
            .unwrap();
        let packet_key = Box::new(early_secret.packet_key(version, suite).unwrap());

        Some((header_key, packet_key))
    }

    #[inline]
    pub(crate) fn initial_keys(&self, dcid: &ConnectionId, side: Side) -> crypto::Keys {
        let secrets = Secrets::initial(self.version, dcid, side).unwrap();
        secrets.keys().unwrap().as_crypto().unwrap()
    }

    #[inline]
    pub(crate) fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> StdResult<(), crypto::ExportKeyingMaterialError> {
        self.ssl
            .export_keyring_material(output, label, context)
            .map_err(|_| crypto::ExportKeyingMaterialError {})
    }

    #[inline]
    pub(crate) fn advance_handshake(&mut self) -> StdResult<(), TransportError> {
        self.early_data_rejected = false;

        if self.handshaking {
            let rc = self.ssl.do_handshake();

            // Update the state of the handshake.
            self.handshaking = self.ssl.is_handshaking();

            self.check_alert()?;
            self.check_ssl_error(rc)?;
        }

        if !self.handshaking {
            let ssl_err = self.ssl.process_post_handshake();
            self.check_alert()?;
            return self.check_ssl_error(ssl_err);
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn check_alert(&self) -> StdResult<(), TransportError> {
        let (alert, ech_rejected) = {
            let shared = self.callbacks.lock_shared_transport()?;
            (shared.alert, shared.ech_rejected)
        };
        if let Some(alert) = alert {
            let err: TransportError = alert.into();
            return Err(self.inject_ech_retry_configs(err, ech_rejected));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn check_ssl_error(&mut self, ssl_err: SslError) -> StdResult<(), TransportError> {
        match ssl_err.value() {
            bffi::SSL_ERROR_NONE => Ok(()),
            bffi::SSL_ERROR_WANT_READ
            | bffi::SSL_ERROR_WANT_WRITE
            | bffi::SSL_ERROR_PENDING_SESSION
            | bffi::SSL_ERROR_PENDING_CERTIFICATE
            | bffi::SSL_ERROR_PENDING_TICKET
            | bffi::SSL_ERROR_WANT_X509_LOOKUP
            | bffi::SSL_ERROR_WANT_PRIVATE_KEY_OPERATION
            | bffi::SSL_ERROR_WANT_CERTIFICATE_VERIFY => {
                // Not an error - retry when we get more data from the peer.
                trace!("SSL:{}", ssl_err.get_description());
                Ok(())
            }
            bffi::SSL_ERROR_EARLY_DATA_REJECTED => {
                // Reset the state to allow retry with 1-RTT.
                self.ssl.reset_early_rejected_data();

                // Indicate that the early data has been rejected for the current handshake.
                self.early_data_rejected = true;
                Ok(())
            }
            _ => {
                // Everything else is fatal.
                let reason = if ssl_err.value() == bffi::SSL_ERROR_SSL {
                    // Error occurred within the SSL library. Get details from the ErrorStack.
                    format!("{}: {:?}", ssl_err, ErrorStack::get())
                } else {
                    format!("{ssl_err}")
                };

                let ech_rejected = self.callbacks.lock_shared_transport()?.ech_rejected;
                let mut err: TransportError = Alert::handshake_failure().into();
                err.reason = reason;
                Err(self.inject_ech_retry_configs(err, ech_rejected))
            }
        }
    }

    fn inject_ech_retry_configs(
        &self,
        mut err: TransportError,
        ech_rejected: bool,
    ) -> TransportError {
        // SSL_get0_ech_retry_configs may only be called after the handshake
        // failed with SSL_R_ECH_REJECTED; otherwise BoringSSL asserts.
        if !ech_rejected {
            return err;
        }
        if let Some(configs) = self.ssl.get_ech_retry_configs() {
            let hex_configs = hex::encode(configs);
            err.reason = format!("{} [ECH_RETRY:{}]", err.reason, hex_configs);
        }
        err
    }
}

fn on_info(state: &str, type_: c_int, value: c_int) {
    if type_ & bffi::SSL_CB_LOOP > 0 {
        trace!("SSL:ACCEPT_LOOP:{state}");
    } else if type_ & bffi::SSL_CB_ALERT > 0 {
        let prefix = if type_ & bffi::SSL_CB_READ > 0 {
            "SSL:ALERT:READ:"
        } else {
            "SSL:ALERT:WRITE:"
        };

        if ((type_ & 0xF0) >> 8) == bffi::SSL3_AL_WARNING {
            warn!("{prefix}{state}");
        } else {
            error!("{prefix}{state}");
        }
    } else if type_ & bffi::SSL_CB_EXIT > 0 {
        if value == 1 {
            trace!("SSL:ACCEPT_EXIT_OK:{state}");
        } else {
            // Not necessarily an actual error. It could just require additional
            // data from the other side.
            trace!("SSL:ACCEPT_EXIT_FAIL:{state}");
        }
    } else if type_ & bffi::SSL_CB_HANDSHAKE_START > 0 {
        trace!("SSL:HANDSHAKE_START:{state}");
    } else if type_ & bffi::SSL_CB_HANDSHAKE_DONE > 0 {
        trace!("SSL:HANDSHAKE_DONE:{state}");
    } else {
        warn!("SSL:unknown event type {type_}:{state}");
    }
}

// Raw callbacks from BoringSSL.
impl SessionState {
    pub(crate) extern "C" fn set_read_secret_callback(
        ssl: *mut bffi::SSL,
        level: bffi::ssl_encryption_level_t,
        cipher: *const bffi::SSL_CIPHER,
        secret: *const u8,
        secret_len: usize,
    ) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            if cipher.is_null() {
                return 0;
            }
            let Some(level) = Level::from_raw(level) else {
                return 0;
            };
            let Some(secret) = (unsafe { raw_slice(secret, secret_len) }) else {
                return 0;
            };
            if secret.is_empty() || secret.len() > Secret::MAX_LEN {
                return 0;
            }
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return 0;
            };
            let Ok(suite) = CipherSuite::from_cipher(cipher) else {
                return 0;
            };
            let secret = Secret::from(secret);
            let res = cb
                .lock_shared()
                .and_then(|mut shared| shared.on_set_read_secret(level, suite, secret));
            map_cb_result(res)
        }))
        .unwrap_or(0)
    }

    pub(crate) extern "C" fn set_write_secret_callback(
        ssl: *mut bffi::SSL,
        level: bffi::ssl_encryption_level_t,
        cipher: *const bffi::SSL_CIPHER,
        secret: *const u8,
        secret_len: usize,
    ) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            if cipher.is_null() {
                return 0;
            }
            let Some(level) = Level::from_raw(level) else {
                return 0;
            };
            let Some(secret) = (unsafe { raw_slice(secret, secret_len) }) else {
                return 0;
            };
            if secret.is_empty() || secret.len() > Secret::MAX_LEN {
                return 0;
            }
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return 0;
            };
            let Ok(suite) = CipherSuite::from_cipher(cipher) else {
                return 0;
            };
            let secret = Secret::from(secret);
            let res = cb
                .lock_shared()
                .and_then(|mut shared| shared.on_set_write_secret(level, suite, secret));
            map_cb_result(res)
        }))
        .unwrap_or(0)
    }

    pub(crate) extern "C" fn add_handshake_data_callback(
        ssl: *mut bffi::SSL,
        level: bffi::ssl_encryption_level_t,
        data: *const u8,
        len: usize,
    ) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            let Some(level) = Level::from_raw(level) else {
                return 0;
            };
            let Some(data) = (unsafe { raw_slice(data, len) }) else {
                return 0;
            };
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return 0;
            };
            let res = cb
                .lock_shared()
                .and_then(|mut shared| shared.on_add_handshake_data(level, data));
            map_cb_result(res)
        }))
        .unwrap_or(0)
    }

    pub(crate) extern "C" fn flush_flight_callback(ssl: *mut bffi::SSL) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return 0;
            };
            let res = cb
                .lock_shared()
                .and_then(|mut shared| shared.on_flush_flight());
            map_cb_result(res)
        }))
        .unwrap_or(0)
    }

    pub(crate) extern "C" fn send_alert_callback(
        ssl: *mut bffi::SSL,
        level: bffi::ssl_encryption_level_t,
        alert: u8,
    ) -> c_int {
        catch_unwind(AssertUnwindSafe(|| {
            let Some(level) = Level::from_raw(level) else {
                return 0;
            };
            let Some(cb) = (unsafe { callback_state(ssl) }) else {
                return 0;
            };
            let res = cb
                .lock_shared()
                .and_then(|mut shared| shared.on_send_alert(level, Alert::from(alert)));
            map_cb_result(res)
        }))
        .unwrap_or(0)
    }

    pub(crate) extern "C" fn info_callback(ssl: *const bffi::SSL, type_: c_int, value: c_int) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if ssl.is_null() {
                return;
            }
            let state = unsafe { ssl_state_string(ssl) };
            on_info(state, type_, value);
        }));
    }
}

pub(crate) struct LevelState {
    pub(crate) builder: SecretsBuilder,
    pub(crate) write_buffer: BytesMut,
}

impl LevelState {
    #[inline]
    fn new(version: QuicVersion, level: Level, ssl: &Ssl) -> Self {
        let capacity = ssl.quic_max_handshake_flight_len(level);

        Self {
            builder: SecretsBuilder::new(version),
            write_buffer: BytesMut::with_capacity(capacity),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn quic_method_callbacks_fail_closed_on_null_pointers() {
        let level = bffi::ssl_encryption_level_t::ssl_encryption_initial;
        assert_eq!(
            SessionState::set_read_secret_callback(
                ptr::null_mut(),
                level,
                ptr::null(),
                ptr::null(),
                0
            ),
            0
        );
        assert_eq!(
            SessionState::set_write_secret_callback(
                ptr::null_mut(),
                level,
                ptr::null(),
                ptr::null(),
                0
            ),
            0
        );
        assert_eq!(
            SessionState::add_handshake_data_callback(ptr::null_mut(), level, ptr::null(), 0),
            0
        );
        assert_eq!(SessionState::flush_flight_callback(ptr::null_mut()), 0);
        assert_eq!(
            SessionState::send_alert_callback(ptr::null_mut(), level, 0),
            0
        );
        SessionState::info_callback(ptr::null(), 0, 0);
    }
}
