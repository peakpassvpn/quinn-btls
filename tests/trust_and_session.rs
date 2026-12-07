//! End-to-end tests for explicit trust stores, ALPN bounds, callback safety,
//! `peer_identity()`, and 0-RTT session resumption.

use btls::pkey::PKey;
use btls::x509::X509;
use bytes::Bytes;
use quinn_btls::{helpers, HandshakeData, QuicSslContext, SessionCache};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn generate_cert(sans: &[&str]) -> (X509, PKey<btls::pkey::Private>) {
    let cert = rcgen::generate_simple_self_signed(
        sans.iter().map(|san| (*san).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap();
    let x509 = X509::from_pem(cert.cert.pem().as_bytes()).unwrap();
    let key = PKey::private_key_from_pem(cert.signing_key.serialize_pem().as_bytes()).unwrap();
    (x509, key)
}

fn spawn_server(server_crypto: quinn_btls::ServerConfig) -> quinn::Endpoint {
    quinn::Endpoint::new(
        helpers::default_endpoint_config(),
        Some(helpers::server_config(Arc::new(server_crypto)).unwrap()),
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

#[tokio::test]
async fn client_trust_store_is_empty_until_populated_and_isolates_custom_ca() {
    let (server_cert, server_key) = generate_cert(&["localhost"]);
    let (other_cert, _) = generate_cert(&["localhost"]);

    let mut server_crypto = quinn_btls::ServerConfig::new().unwrap();
    server_crypto
        .ctx_mut()
        .set_certificate(server_cert.clone())
        .unwrap();
    server_crypto.ctx_mut().set_private_key(server_key).unwrap();
    let server = spawn_server(server_crypto);
    let addr = server.local_addr().unwrap();

    // 1. Default ClientConfig has an empty trust store and rejects unverified peers.
    let empty_client = quinn::ClientConfig::new(Arc::new(quinn_btls::ClientConfig::new().unwrap()));
    let client_ep = helpers::client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let accept_empty = tokio::spawn({
        let server = server.clone();
        async move {
            if let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        }
    });
    assert!(
        client_ep
            .connect_with(empty_client, addr, "localhost")
            .unwrap()
            .await
            .is_err(),
        "empty default trust store must reject server certificate"
    );
    let _ = accept_empty.await;

    // 2. Client trusting only `other_cert` rejects `server_cert`.
    let mut wrong_ca_crypto = quinn_btls::ClientConfig::new().unwrap();
    wrong_ca_crypto
        .ctx_mut()
        .cert_store_mut()
        .add_cert(other_cert)
        .unwrap();
    let wrong_ca_client = quinn::ClientConfig::new(Arc::new(wrong_ca_crypto));
    let accept_wrong = tokio::spawn({
        let server = server.clone();
        async move {
            if let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        }
    });
    assert!(
        client_ep
            .connect_with(wrong_ca_client, addr, "localhost")
            .unwrap()
            .await
            .is_err(),
        "isolated custom CA store must reject unrelated certificate"
    );
    let _ = accept_wrong.await;

    // 3. Client trusting `server_cert` succeeds, and `peer_identity()` returns `None` on both sides.
    let mut trusted_crypto = quinn_btls::ClientConfig::new().unwrap();
    trusted_crypto
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert)
        .unwrap();
    let trusted_client = quinn::ClientConfig::new(Arc::new(trusted_crypto));
    let accept_ok = async { server.accept().await.unwrap().await.unwrap() };
    let dial_ok = async {
        client_ep
            .connect_with(trusted_client, addr, "localhost")
            .unwrap()
            .await
            .unwrap()
    };
    let (server_conn, client_conn) = tokio::join!(accept_ok, dial_ok);
    assert!(server_conn.peer_identity().is_none());
    assert!(client_conn.peer_identity().is_none());
}

#[tokio::test]
async fn server_mtls_trust_store_isolates_custom_client_ca() {
    let (server_cert, server_key) = generate_cert(&["localhost"]);
    let (client_cert, client_key) = generate_cert(&["client.example"]);
    let (untrusted_client_cert, untrusted_client_key) = generate_cert(&["client.example"]);

    let mut server_crypto = quinn_btls::ServerConfig::new().unwrap();
    server_crypto
        .ctx_mut()
        .set_certificate(server_cert.clone())
        .unwrap();
    server_crypto.ctx_mut().set_private_key(server_key).unwrap();
    server_crypto.verify_peer(true);
    server_crypto
        .ctx_mut()
        .cert_store_mut()
        .add_cert(client_cert.clone())
        .unwrap();
    let server = spawn_server(server_crypto);
    let addr = server.local_addr().unwrap();
    let client_ep = helpers::client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

    // Untrusted client cert is rejected by mTLS server.
    let mut untrusted_client = quinn_btls::ClientConfig::new().unwrap();
    untrusted_client
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert.clone())
        .unwrap();
    untrusted_client
        .ctx_mut()
        .set_certificate(untrusted_client_cert)
        .unwrap();
    untrusted_client
        .ctx_mut()
        .set_private_key(untrusted_client_key)
        .unwrap();
    let accept_untrusted = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.unwrap().await }
    });
    let dial_untrusted = client_ep
        .connect_with(
            quinn::ClientConfig::new(Arc::new(untrusted_client)),
            addr,
            "localhost",
        )
        .unwrap()
        .await;
    let server_res = accept_untrusted.await.unwrap();
    assert!(
        dial_untrusted.is_err() || server_res.is_err(),
        "mTLS server must reject client certificate from untrusted CA"
    );

    // Trusted client cert is accepted by mTLS server.
    let mut trusted_client = quinn_btls::ClientConfig::new().unwrap();
    trusted_client
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert)
        .unwrap();
    trusted_client
        .ctx_mut()
        .set_certificate(client_cert)
        .unwrap();
    trusted_client
        .ctx_mut()
        .set_private_key(client_key)
        .unwrap();
    let accept_ok = async { server.accept().await.unwrap().await.unwrap() };
    let dial_ok = async {
        client_ep
            .connect_with(
                quinn::ClientConfig::new(Arc::new(trusted_client)),
                addr,
                "localhost",
            )
            .unwrap()
            .await
            .unwrap()
    };
    let (s_conn, c_conn) = tokio::join!(accept_ok, dial_ok);
    let (mut send, mut recv) = c_conn.open_bi().await.unwrap();
    let server_echo = tokio::spawn(async move {
        let (mut s_send, mut s_recv) = s_conn.accept_bi().await.unwrap();
        let data = s_recv.read_to_end(64).await.unwrap();
        s_send.write_all(&data).await.unwrap();
        s_send.finish().unwrap();
        s_conn.closed().await;
    });
    send.write_all(b"mtls-ok").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"mtls-ok");
    c_conn.close(0u32.into(), b"done");
    let _ = server_echo.await;
}

#[tokio::test]
async fn alpn_max_length_negotiates_and_mismatch_aborts_cleanly() {
    let (server_cert, server_key) = generate_cert(&["localhost"]);
    let max_alpn = vec![b'p'; 255];

    let mut server_crypto = quinn_btls::ServerConfig::new().unwrap();
    server_crypto
        .ctx_mut()
        .set_certificate(server_cert.clone())
        .unwrap();
    server_crypto.ctx_mut().set_private_key(server_key).unwrap();
    server_crypto
        .set_alpn(std::slice::from_ref(&max_alpn))
        .unwrap();
    let server = spawn_server(server_crypto);
    let addr = server.local_addr().unwrap();
    let client_ep = helpers::client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

    // Mismatched ALPN triggers `SSL_TLSEXT_ERR_ALERT_FATAL` without crashing.
    let mut mismatch_client = quinn_btls::ClientConfig::new().unwrap();
    mismatch_client
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert.clone())
        .unwrap();
    mismatch_client.set_alpn(&[b"h3".to_vec()]).unwrap();
    let accept_mismatch = tokio::spawn({
        let server = server.clone();
        async move {
            if let Some(incoming) = server.accept().await {
                let _ = incoming.await;
            }
        }
    });
    assert!(client_ep
        .connect_with(
            quinn::ClientConfig::new(Arc::new(mismatch_client)),
            addr,
            "localhost",
        )
        .unwrap()
        .await
        .is_err());
    let _ = accept_mismatch.await;

    // Matching 255-byte ALPN succeeds and reports the negotiated protocol.
    let mut ok_client = quinn_btls::ClientConfig::new().unwrap();
    ok_client
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert)
        .unwrap();
    ok_client.set_alpn(std::slice::from_ref(&max_alpn)).unwrap();
    let accept_ok = async { server.accept().await.unwrap().await.unwrap() };
    let dial_ok = async {
        client_ep
            .connect_with(
                quinn::ClientConfig::new(Arc::new(ok_client)),
                addr,
                "localhost",
            )
            .unwrap()
            .await
            .unwrap()
    };
    let (server_conn, client_conn) = tokio::join!(accept_ok, dial_ok);
    let server_hd = server_conn
        .handshake_data()
        .unwrap()
        .downcast::<HandshakeData>()
        .unwrap();
    let client_hd = client_conn
        .handshake_data()
        .unwrap()
        .downcast::<HandshakeData>()
        .unwrap();
    assert_eq!(server_hd.protocol.as_deref(), Some(max_alpn.as_slice()));
    assert_eq!(client_hd.protocol.as_deref(), Some(max_alpn.as_slice()));
}

#[tokio::test]
async fn session_resumption_0rtt_round_trip() {
    let (server_cert, server_key) = generate_cert(&["localhost"]);

    let mut server_crypto = quinn_btls::ServerConfig::new().unwrap();
    server_crypto
        .ctx_mut()
        .set_certificate(server_cert.clone())
        .unwrap();
    server_crypto.ctx_mut().set_private_key(server_key).unwrap();
    let server = spawn_server(server_crypto);
    let addr = server.local_addr().unwrap();

    let mut client_crypto = quinn_btls::ClientConfig::new().unwrap();
    client_crypto
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert)
        .unwrap();
    let cache = client_crypto.get_session_cache();
    let client_cfg = quinn::ClientConfig::new(Arc::new(client_crypto));
    let client_ep = helpers::client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();

    // First connection establishes 1-RTT and receives a NewSessionTicket.
    let server_first = tokio::spawn({
        let server = server.clone();
        async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(64).await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        }
    });

    let conn1 = client_ep
        .connect_with(client_cfg.clone(), addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn1.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"ping");
    assert!(
        cache.get(Bytes::from_static(b"localhost")).is_some(),
        "session ticket must be cached via new_session_callback"
    );
    conn1.close(0u32.into(), b"done");
    let _ = server_first.await;

    // Second connection resumes with 0-RTT using the cached session.
    let server_second = tokio::spawn({
        let server = server.clone();
        async move {
            let incoming = server.accept().await.unwrap();
            let connecting = incoming.accept().unwrap();
            let (conn, _) = connecting.into_0rtt().unwrap_or_else(|_| unreachable!());
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(64).await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        }
    });

    let connecting = client_ep
        .connect_with(client_cfg, addr, "localhost")
        .unwrap();
    let (conn2, zero_rtt_accepted) = connecting
        .into_0rtt()
        .map_err(|_| "expected cached session to enable client 0-RTT")
        .unwrap();
    let (mut send, mut recv) = conn2.open_bi().await.unwrap();
    send.write_all(b"early-ping").await.unwrap();
    send.finish().unwrap();
    assert!(zero_rtt_accepted.await);
    assert_eq!(recv.read_to_end(64).await.unwrap(), b"early-ping");
    conn2.close(0u32.into(), b"done");
    let _ = server_second.await;
}

struct PanickingCache {
    panicked: AtomicBool,
}

impl SessionCache for PanickingCache {
    fn put(&self, _: Bytes, _: Bytes) {
        self.panicked.store(true, Ordering::SeqCst);
        panic!("simulated panic inside SessionCache::put");
    }

    fn get(&self, _: Bytes) -> Option<Bytes> {
        None
    }

    fn remove(&self, _: Bytes) {}

    fn clear(&self) {}
}

#[tokio::test]
async fn panic_in_new_session_callback_is_caught_without_ub_or_connection_drop() {
    let (server_cert, server_key) = generate_cert(&["localhost"]);

    let mut server_crypto = quinn_btls::ServerConfig::new().unwrap();
    server_crypto
        .ctx_mut()
        .set_certificate(server_cert.clone())
        .unwrap();
    server_crypto.ctx_mut().set_private_key(server_key).unwrap();
    let server = spawn_server(server_crypto);
    let addr = server.local_addr().unwrap();

    let cache = Arc::new(PanickingCache {
        panicked: AtomicBool::new(false),
    });
    let mut client_crypto = quinn_btls::ClientConfig::new().unwrap();
    client_crypto
        .ctx_mut()
        .cert_store_mut()
        .add_cert(server_cert)
        .unwrap();
    client_crypto.set_session_cache(cache.clone());

    let client_ep = helpers::client_endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let msg = recv.read_to_end(64).await.unwrap();
        send.write_all(&msg).await.unwrap();
        send.finish().unwrap();
        conn.closed().await;
    });

    let conn = client_ep
        .connect_with(
            quinn::ClientConfig::new(Arc::new(client_crypto)),
            addr,
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"survives-callback-panic").await.unwrap();
    send.finish().unwrap();
    assert_eq!(
        recv.read_to_end(64).await.unwrap(),
        b"survives-callback-panic"
    );
    assert!(cache.panicked.load(Ordering::SeqCst));
    conn.close(0u32.into(), b"done");
    let _ = server_task.await;
}
