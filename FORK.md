# This fork

sail's fork of [0x676e67/quinn-btls](https://github.com/0x676e67/quinn-btls),
the BoringSSL (btls) crypto provider for quinn. sail pins revisions of the
`sail` branch; `main` is kept the same as `sail`.

Upstream is archived (its last push was on 2026-04-15), so
there is nothing more to merge and no pull request can be offered there.
Its own upstream, quinn-rs/quinn-boring, is built on the `boring` crate,
not btls. The branch is never rebased or force-pushed: a pinned revision
has to stay reachable.

## Patches

- **Exporter context**: `SSL_export_keying_material` was told to use the
  context only when it was empty, so every export ran with an empty one.
  TUIC's authentication token is an export with the password as context
  and never matched other implementations. QUIC is TLS 1.3 only, where no
  context and an empty one are the same, so the context is always used.
- **ECH retry configs**: `SSL_get0_ech_retry_configs` was called on every
  fatal handshake error, which BoringSSL allows only after
  `SSL_R_ECH_REJECTED`. Debug builds aborted on any failed handshake. The
  configs are now read only once ECH was rejected.
- **SNI and fallible calls**: RFC 6066 forbids IP literals in SNI; SNI is
  now set only for DNS names, and an IP server name is still verified
  against the certificate's IP SANs. Fallible BoringSSL calls return
  errors instead of panicking.
- **Session ticket in 1-RTT**: BoringSSL writes the server's
  NewSessionTicket before quinn has the 1-RTT keys. It was filed under the
  Handshake space and lost with those keys, so clients never resumed and
  0-RTT never happened against a quinn-btls server. Application data now
  waits for the 1-RTT keys.
- **ECH config list**: `ClientConfig::set_ech_config_list` sets the
  ECHConfigList each session offers ECH with (`SSL_set1_ech_config_list`
  on each SSL, before the ClientHello); a list BoringSSL cannot parse is an
  error when it is set. `ClientConfig` is `Clone`, sharing the context and
  the session cache, so that a client can offer a list per connection, as
  one looked up in DNS. `HandshakeData::ech_accepted` says whether the
  handshake was the encrypted ClientHello's, on both sides.
- **lru 0.18**: past RUSTSEC-2026-0253 (`LruCache::pop` not panic-safe).
  The session cache's keys are `Bytes`, whose drop cannot panic, so the
  flaw was not reachable; the advisory is closed all the same.

- **AES header keys**: initialize the whole native key schedule before
  using it as a Rust value. AES-128 writes only part of the schedule;
  the unused words must still be initialized. This provider calls the
  native API directly, so a fix in btls's AES wrapper alone is insufficient.
- **Explicit trust stores**: `ClientConfig::new` and `ServerConfig::new`
  no longer implicitly load host default verification paths into their
  `X509Store`; callers configure trusted roots or default paths
  explicitly. `QuicSslContext::cert_store_mut` documents that shared
  stores attached via `set_cert_store_ref` / `set_cert_store` must not
  be mutated.
- **Callback safety and ALPN validation**: BoringSSL `ex_data` now holds
  a typed `Arc<CallbackState>` registered with `Ssl::new_ex_index` and
  synchronized internally instead of aliasing `&mut` pointers into
  boxed sessions across FFI calls. All nine `extern "C"` callbacks guard
  against unwinding and null/zero-length raw slices while preserving
  BoringSSL's per-callback error and `SSL_SESSION` reference-counting
  conventions. ALPN protocol lengths are validated to `1..=255`, and
  `peer_identity()` returns `None` instead of panicking.

## When it could go away

Not while upstream is archived: this fork is where quinn-btls is
maintained for sail. The patches are bug fixes except for the ECH
config list feature, none of them specific to sail; if upstream comes
back, or a maintained successor has equivalents of them, sail can depend
on that instead.
