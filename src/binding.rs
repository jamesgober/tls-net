//! RFC 9266 `tls-exporter` channel binding over TCP (D-163).
//!
//! rustls 0.23's unbuffered connections have no exporter. What they do have
//! is the key-log interface, which hands out secrets by label, and asks first
//! (`will_log`) whether the hook wants each one. When channel binding is on,
//! every connection gets its own copy of its rustls configuration whose key
//! log is a [`Capture`]: it says yes to `EXPORTER_SECRET` alone, keeps that
//! secret until the handshake completes, derives the 32-byte value from it
//! with the negotiated suite's own rustls HKDF (the two steps rustls's own
//! exporter runs, RFC 8446 section 7.5), and wipes it. A failed or dropped
//! session wipes whatever the capture holds. rustls keeps its own copy of the
//! secret for the life of the connection, as it always does; what is wiped
//! here is the second copy. QUIC connections have rustls's
//! exporter and do not come here.
//!
//! When tls-net moves to rustls 0.24, whose unbuffered connections export
//! keying material, this module goes and the public calls stay.

// The test helpers below serve the handshake tests, which need a provider.
#![cfg_attr(
    all(test, not(any(feature = "aws-lc", feature = "ring"))),
    allow(dead_code)
)]

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crypt_io::Zeroizing;
use rustls::crypto::tls13::OkmBlock;
use rustls::{CommonState, ProtocolVersion, SupportedCipherSuite, Tls13CipherSuite};

use crate::error::{BindingUnavailable, TlsError};

/// The RFC 9266 exporter label.
pub(crate) const LABEL: &[u8] = b"EXPORTER-Channel-Binding";
/// The key-log label of the TLS 1.3 exporter master secret.
const EXPORTER_SECRET: &str = "EXPORTER_SECRET";
/// Room for the largest TLS 1.3 hash (SHA-384 is 48 bytes).
const MAX_SECRET: usize = 64;

/// What a capture holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Nothing yet.
    Empty,
    /// The exporter master secret, until the handshake completes.
    Secret,
    /// The channel binding value.
    Value,
    /// The handshake negotiated TLS 1.2, which has no `tls-exporter` here.
    NotTls13,
    /// Wiped: the session failed or ended, a second secret arrived, or the
    /// value could not be derived.
    Wiped,
}

/// The state and its bytes. The secret is written into `bytes` and wiped
/// there: an enum that carried it would copy it on every change of state and
/// leave the old bytes behind, since writing a smaller variant does not clear
/// the rest.
struct Slot {
    state: State,
    /// The secret (`len` bytes), or the value (the first 32); the rest zero.
    bytes: Zeroizing<[u8; MAX_SECRET]>,
    len: usize,
}

impl Slot {
    fn empty() -> Self {
        Slot {
            state: State::Empty,
            bytes: Zeroizing::new([0; MAX_SECRET]),
            len: 0,
        }
    }

    /// Wipes the bytes where they are (the old buffer is zeroed by its drop,
    /// in place), and moves to `state`.
    fn clear(&mut self, state: State) {
        self.bytes = Zeroizing::new([0; MAX_SECRET]);
        self.len = 0;
        self.state = state;
    }
}

/// One connection's key log. It never logs anything itself: it keeps the one
/// secret it accepts, and passes every label to the configuration's own key
/// log (`dangerous_key_log`, when set) exactly as that log asks.
pub(crate) struct Capture {
    inner: Arc<dyn rustls::KeyLog>,
    slot: Mutex<Slot>,
    /// Every label rustls handed to `log`, for the tests.
    #[cfg(test)]
    seen: Mutex<Vec<String>>,
}

impl fmt::Debug for Capture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the bytes (T-8).
        f.write_str("Capture")
    }
}

impl Capture {
    fn new(inner: Arc<dyn rustls::KeyLog>) -> Self {
        Capture {
            inner,
            slot: Mutex::new(Slot::empty()),
            #[cfg(test)]
            seen: Mutex::new(Vec::new()),
        }
    }

    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the capture holds the secret now (tests).
    #[cfg(test)]
    pub(crate) fn holds_secret(&self) -> bool {
        self.slot().state == State::Secret
    }

    /// Whether the capture holds the value now (tests).
    #[cfg(test)]
    pub(crate) fn holds_value(&self) -> bool {
        self.slot().state == State::Value
    }

    /// The whole buffer as it is in memory now (tests).
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> [u8; MAX_SECRET] {
        *self.slot().bytes
    }

    /// The labels rustls handed to `log` (tests).
    #[cfg(test)]
    pub(crate) fn seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl rustls::KeyLog for Capture {
    fn will_log(&self, label: &str) -> bool {
        #[cfg(test)]
        if fault::on(Fault::TrafficSecrets) {
            return true;
        }
        label == EXPORTER_SECRET || self.inner.will_log(label)
    }

    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        #[cfg(test)]
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(label.to_owned());
        #[cfg(test)]
        let unasked = fault::on(Fault::ForwardsUnasked);
        #[cfg(not(test))]
        let unasked = false;
        if self.inner.will_log(label) || unasked {
            self.inner.log(label, client_random, secret);
        }
        #[cfg(test)]
        let planted = fault::on(Fault::TrafficSecrets);
        #[cfg(not(test))]
        let planted = false;
        if label != EXPORTER_SECRET && !planted {
            return;
        }
        let mut slot = self.slot();
        #[cfg(test)]
        if fault::on(Fault::SecondSecretReplaces) {
            slot.clear(State::Empty);
        }
        // One exporter secret per connection. A second one is not something
        // rustls sends; if it ever did, neither is trusted.
        if slot.state == State::Empty && secret.len() <= MAX_SECRET {
            slot.bytes[..secret.len()].copy_from_slice(secret);
            slot.len = secret.len();
            slot.state = State::Secret;
        } else {
            slot.clear(State::Wiped);
        }
    }
}

/// A session's handle on its capture. Dropping it wipes the capture, even
/// while the connection (which holds the capture through its configuration)
/// is still alive elsewhere.
pub(crate) struct Binding(Arc<Capture>);

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding")
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        #[cfg(test)]
        if fault::on(Fault::DropKeepsBytes) {
            return;
        }
        self.wipe();
    }
}

impl Binding {
    /// A fresh capture over `inner`, the configuration's own key log.
    fn capture(inner: Arc<dyn rustls::KeyLog>) -> Arc<Capture> {
        #[cfg(test)]
        if fault::on(Fault::SharedHook) {
            return fault::shared(inner);
        }
        Arc::new(Capture::new(inner))
    }

    /// A copy of `config` for one connection, with its own capture. The copy
    /// is shallow but for the ALPN list: the certificates, the session cache,
    /// and the ticket keys stay shared behind their `Arc`s, so resumption
    /// works as before.
    pub(crate) fn server(
        config: &Arc<rustls::ServerConfig>,
    ) -> (Arc<rustls::ServerConfig>, Binding) {
        let capture = Binding::capture(Arc::clone(&config.key_log));
        let mut copy = rustls::ServerConfig::clone(config);
        copy.key_log = Arc::clone(&capture) as Arc<dyn rustls::KeyLog>;
        (Arc::new(copy), Binding(capture))
    }

    /// As [`server`](Self::server), for a client configuration.
    pub(crate) fn client(
        config: &Arc<rustls::ClientConfig>,
    ) -> (Arc<rustls::ClientConfig>, Binding) {
        let capture = Binding::capture(Arc::clone(&config.key_log));
        let mut copy = rustls::ClientConfig::clone(config);
        copy.key_log = Arc::clone(&capture) as Arc<dyn rustls::KeyLog>;
        (Arc::new(copy), Binding(capture))
    }

    /// At handshake completion: the value from the secret, then the secret
    /// wiped. TLS 1.2 keeps nothing.
    pub(crate) fn finish(&self, common: &CommonState) {
        let mut slot = self.0.slot();
        let tls13 = common.protocol_version() == Some(ProtocolVersion::TLSv1_3);
        let value = if tls13 && slot.state == State::Secret {
            tls13_suite(common).and_then(|s| derive(s, &slot.bytes[..slot.len]))
        } else {
            None
        };
        #[cfg(test)]
        let planted = fault::on(Fault::SecretLeftBehind);
        #[cfg(not(test))]
        let planted = false;
        if !planted {
            slot.clear(if tls13 { State::Wiped } else { State::NotTls13 });
        }
        if let Some(value) = value {
            slot.bytes[..value.len()].copy_from_slice(&value[..]);
            slot.len = value.len();
            slot.state = State::Value;
        }
    }

    /// The session failed: nothing stays.
    pub(crate) fn failed(&self) {
        #[cfg(test)]
        if fault::on(Fault::FailureKeepsBytes) {
            return;
        }
        self.wipe();
    }

    /// Wipes whatever the capture holds.
    fn wipe(&self) {
        self.0.slot().clear(State::Wiped);
    }

    /// The value, once `finish` has run.
    pub(crate) fn value(&self) -> Result<[u8; 32], TlsError> {
        let slot = self.0.slot();
        match slot.state {
            State::Value => {
                let mut value = [0u8; 32];
                value.copy_from_slice(&slot.bytes[..32]);
                Ok(value)
            }
            #[cfg(test)]
            State::NotTls13 if fault::on(Fault::Tls12Value) => Ok([0; 32]),
            State::NotTls13 => Err(TlsError::ChannelBindingUnavailable(
                BindingUnavailable::Tls12,
            )),
            // After completion with TLS 1.3 the value is always there; this
            // is a fault, not a state a caller can fix.
            State::Empty | State::Secret | State::Wiped => Err(TlsError::Other),
        }
    }

    /// The planted fault "value before completion": derives from a secret the
    /// capture still holds mid-handshake (tests only).
    #[cfg(test)]
    pub(crate) fn early(&self, common: &CommonState) -> Option<[u8; 32]> {
        if !fault::on(Fault::EarlyRelease) {
            return None;
        }
        let slot = self.0.slot();
        if slot.state != State::Secret {
            return None;
        }
        tls13_suite(common)
            .and_then(|s| derive(s, &slot.bytes[..slot.len]))
            .map(|v| *v)
    }

    /// The capture, for the tests.
    #[cfg(test)]
    pub(crate) fn capture_for_test(&self) -> Arc<Capture> {
        Arc::clone(&self.0)
    }
}

fn tls13_suite(common: &CommonState) -> Option<&'static Tls13CipherSuite> {
    match common.negotiated_cipher_suite()? {
        SupportedCipherSuite::Tls13(s) => Some(s),
        SupportedCipherSuite::Tls12(_) => None,
    }
}

/// `TLS-Exporter("EXPORTER-Channel-Binding", "", 32)` from the exporter
/// master secret (RFC 8446 section 7.5, RFC 9266):
///
/// ```text
/// HKDF-Expand-Label(Derive-Secret(secret, label, ""), "exporter", Hash(""), 32)
/// ```
///
/// with the suite's own HKDF and hash, the calls rustls's own exporter makes.
/// `None` when the secret is not one hash long.
fn derive(suite: &Tls13CipherSuite, secret: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let empty_hash = suite.common.hash_provider.hash(&[]);
    let empty_hash = empty_hash.as_ref();
    let expander = suite.hkdf_provider.expander_for_okm(&OkmBlock::new(secret));
    let hash_len = expander.hash_len();
    if secret.len() != hash_len {
        return None;
    }
    #[cfg(test)]
    let label: &[u8] = if fault::on(Fault::WrongLabel) {
        b"EXPORTER-channel-binding"
    } else {
        LABEL
    };
    #[cfg(not(test))]
    let label = LABEL;
    let inner: OkmBlock = with_label(label, empty_hash, hash_len, |info| {
        expander.expand_block(info)
    });
    let expander = suite.hkdf_provider.expander_for_okm(&inner);
    let mut out = Zeroizing::new([0u8; 32]);
    with_label(b"exporter", empty_hash, 32, |info| {
        expander.expand_slice(info, &mut out[..])
    })
    .ok()?;
    Some(out)
}

/// Calls `f` with the `HkdfLabel` of RFC 8446 section 7.1 as slices.
fn with_label<T>(label: &[u8], context: &[u8], len: usize, f: impl FnOnce(&[&[u8]]) -> T) -> T {
    const PREFIX: &[u8] = b"tls13 ";
    // Lengths are fixed by the callers: 24 or 8 bytes of label, a 32- or
    // 48-byte hash, at most 48 bytes out.
    let out_len = u16::try_from(len).unwrap_or(0).to_be_bytes();
    let label_len = [u8::try_from(PREFIX.len() + label.len()).unwrap_or(0)];
    let context_len = [u8::try_from(context.len()).unwrap_or(0)];
    f(&[
        &out_len[..],
        &label_len[..],
        PREFIX,
        label,
        &context_len[..],
        context,
    ])
}

/// Faults planted on purpose, to show the tests catch each one.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// One hook shared by every connection (on this thread).
    SharedHook,
    /// A hook that says yes to every secret, traffic secrets included, and
    /// keeps what it is given.
    TrafficSecrets,
    /// The value handed out before the handshake completes.
    EarlyRelease,
    /// The secret's bytes not wiped when the value replaces them.
    SecretLeftBehind,
    /// A failed session keeps what its capture holds: the secret mid
    /// handshake, the value when a check at completion fails.
    FailureKeepsBytes,
    /// A dropped session keeps what its capture holds.
    DropKeepsBytes,
    /// A TLS 1.2 session gives a value.
    Tls12Value,
    /// A second exporter secret replaces the first.
    SecondSecretReplaces,
    /// Secrets go to the configuration's key log without asking it.
    ForwardsUnasked,
    /// The server binds the host group's full configuration, not the one the
    /// group choice picked (D-165).
    BindsFullConfig,
    /// The value derived under another label.
    WrongLabel,
}

#[cfg(test)]
pub(crate) mod fault {
    use std::cell::{Cell, RefCell};
    use std::sync::Arc;

    use super::{Capture, Fault};

    thread_local! {
        static PLANTED: Cell<Option<Fault>> = const { Cell::new(None) };
        static SHARED: RefCell<Option<Arc<Capture>>> = const { RefCell::new(None) };
    }

    pub(crate) fn on(f: Fault) -> bool {
        PLANTED.with(|p| p.get() == Some(f))
    }

    pub(super) fn shared(inner: Arc<dyn rustls::KeyLog>) -> Arc<Capture> {
        SHARED.with(|s| {
            Arc::clone(
                s.borrow_mut()
                    .get_or_insert_with(|| Arc::new(Capture::new(inner))),
            )
        })
    }

    /// Plants `f` on this thread until the guard drops.
    pub(crate) fn plant(f: Fault) -> Planted {
        PLANTED.with(|p| p.set(Some(f)));
        Planted
    }

    pub(crate) struct Planted;

    impl Drop for Planted {
        fn drop(&mut self) {
            PLANTED.with(|p| p.set(None));
            SHARED.with(|s| s.borrow_mut().take());
        }
    }
}

#[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
mod tests {
    use std::sync::{Arc, Mutex};

    use rustls::NamedGroup as N;
    use rustls::client::{KeyShareSelection, KeyShareSelector};
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    use super::{Capture, EXPORTER_SECRET, Fault, LABEL, MAX_SECRET, derive, fault};
    use crate::server::tests::CLOCK_AHEAD;
    use crate::session::{ClientSession, Event, MIN_OUTPUT_BUFFER, ServerSession};
    use crate::{
        BindingUnavailable, CertificateProblem, ClientAuth, HandshakeKind, HandshakeLimits,
        KeySource, TlsClient, TlsError, TlsServer, TrustAnchors,
    };

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn tls_server(on: bool) -> TlsServer {
        TlsServer::builder()
            .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
            .unwrap()
            .channel_binding(on)
            .build()
            .unwrap()
    }

    fn tls_client(limits: HandshakeLimits) -> TlsClient {
        TlsClient::builder()
            .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
            .channel_binding(true)
            .resumption(0)
            .limits(limits)
            .build()
            .unwrap()
    }

    /// Fills every random buffer with the same byte: two clients built on
    /// it send the same client random. Key shares come from the provider's
    /// own generator, so the secrets still differ.
    #[derive(Debug)]
    struct Fixed;

    impl rustls::crypto::SecureRandom for Fixed {
        fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
            buf.fill(7);
            Ok(())
        }
    }

    /// Records the client random and exporter secret a stock client logs.
    #[derive(Debug, Default)]
    struct Recorder(Mutex<Vec<(Vec<u8>, Vec<u8>)>>);

    impl rustls::KeyLog for Recorder {
        fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
            if label == EXPORTER_SECRET {
                self.0
                    .lock()
                    .unwrap()
                    .push((client_random.to_vec(), secret.to_vec()));
            }
        }
    }

    fn build_provider(fixed_random: bool) -> rustls::crypto::CryptoProvider {
        let mut p = crate::provider::parts().unwrap().base;
        if fixed_random {
            p.secure_random = &Fixed;
        }
        p
    }

    static TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    fn stock_client_builder(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert> {
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&data("ca.pem")) {
            roots.add(c.unwrap()).unwrap();
        }
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
    }

    fn stock_client_config(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
        log: Arc<Recorder>,
    ) -> rustls::ClientConfig {
        let mut config = stock_client_builder(provider, versions).with_no_client_auth();
        config.key_log = log;
        config
    }

    fn connect(config: Arc<rustls::ClientConfig>) -> rustls::Connection {
        let name = ServerName::try_from("localhost").unwrap();
        rustls::ClientConnection::new(config, name).unwrap().into()
    }

    fn stock_client(
        provider: rustls::crypto::CryptoProvider,
        log: Arc<Recorder>,
    ) -> rustls::Connection {
        connect(Arc::new(stock_client_config(provider, TLS13, log)))
    }

    fn stock_server_config(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ServerConfig> {
        let certs = CertificateDer::pem_slice_iter(&data("site.pem"))
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&data("site.key")).unwrap();
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    enum Ours {
        Server(ServerSession),
        Client(ClientSession),
    }

    /// A tls-net session against a stock rustls connection.
    struct Pair {
        ours: Ours,
        theirs: rustls::Connection,
        to_ours: Vec<u8>,
        out: Vec<u8>,
        done: bool,
    }

    impl Pair {
        fn new(ours: Ours, theirs: rustls::Connection) -> Pair {
            Pair {
                ours,
                theirs,
                to_ours: Vec::new(),
                out: vec![0u8; 4 * MIN_OUTPUT_BUFFER],
                done: false,
            }
        }

        fn server(server: &TlsServer, log: Arc<Recorder>, fixed_random: bool) -> Pair {
            Pair::server_for(server, stock_client(build_provider(fixed_random), log))
        }

        fn server_for(server: &TlsServer, theirs: rustls::Connection) -> Pair {
            Pair::new(Ours::Server(server.accept().unwrap()), theirs)
        }

        fn client(client: &TlsClient) -> Pair {
            Pair::client_over(client, TLS13)
        }

        fn client_over(
            client: &TlsClient,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> Pair {
            let config = stock_server_config(build_provider(false), versions);
            let theirs = rustls::ServerConnection::new(config).unwrap().into();
            Pair::new(Ours::Client(client.connect("localhost").unwrap()), theirs)
        }

        /// One round trip: the stock side writes, tls-net runs until idle,
        /// the stock side reads. True once both sides are done.
        fn turn(&mut self) -> Result<bool, TlsError> {
            while self.theirs.wants_write() {
                self.theirs.write_tls(&mut self.to_ours).unwrap();
            }
            let mut written = 0;
            loop {
                let out = &mut self.out[written..];
                let p = match &mut self.ours {
                    Ours::Server(s) => s.step(&mut self.to_ours, out)?,
                    Ours::Client(c) => c.step(&mut self.to_ours, out)?,
                };
                let (consumed, w) = (p.consumed, p.written);
                self.done |= p.event == Event::HandshakeComplete;
                let idle = p.event == Event::NeedInput;
                self.to_ours.drain(..consumed);
                written += w;
                if idle && consumed == 0 && w == 0 {
                    break;
                }
            }
            let mut rd = &self.out[..written];
            while !rd.is_empty() {
                self.theirs.read_tls(&mut rd).unwrap();
            }
            self.theirs
                .process_new_packets()
                .map_err(|_| TlsError::PeerMisbehaved)?;
            Ok(self.done && !self.theirs.is_handshaking() && !self.theirs.wants_write())
        }

        fn finish(&mut self) -> Result<(), TlsError> {
            for _ in 0..16 {
                if self.turn()? {
                    return Ok(());
                }
            }
            Err(TlsError::Other)
        }

        fn ours_value(&self) -> Result<[u8; 32], TlsError> {
            match &self.ours {
                Ours::Server(s) => s.channel_binding(),
                Ours::Client(c) => c.channel_binding(),
            }
        }

        fn theirs_value(&self) -> [u8; 32] {
            self.theirs
                .export_keying_material([0u8; 32], LABEL, None)
                .unwrap()
        }

        fn capture(&self) -> Arc<Capture> {
            match &self.ours {
                Ours::Server(s) => s.capture(),
                Ours::Client(c) => c.capture(),
            }
            .unwrap()
        }
    }

    /// Both ends agree, tls-net as server and as client.
    fn check_matches_peer() -> Result<(), String> {
        let mut s = Pair::server(&tls_server(true), Arc::default(), false);
        let mut c = Pair::client(&tls_client(HandshakeLimits::client()));
        for p in [&mut s, &mut c] {
            p.finish().map_err(|e| e.to_string())?;
            let ours = p.ours_value().map_err(|e| e.to_string())?;
            if ours != p.theirs_value() {
                return Err("the value differs from the peer's".into());
            }
        }
        Ok(())
    }

    /// Two connections whose clients send the same client random, with both
    /// handshakes in flight at once: each server session gets its own
    /// client's value, never the other's.
    fn check_isolated() -> Result<(), String> {
        let server = tls_server(true);
        let (log_a, log_b) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
        let mut a = Pair::server(&server, Arc::clone(&log_a), true);
        let mut b = Pair::server(&server, Arc::clone(&log_b), true);
        // Each server has sent its Finished, so each holds its secret.
        a.turn().map_err(|e| e.to_string())?;
        b.turn().map_err(|e| e.to_string())?;
        a.finish().map_err(|e| e.to_string())?;
        b.finish().map_err(|e| e.to_string())?;
        let (ra, rb) = (
            log_a.0.lock().unwrap().clone(),
            log_b.0.lock().unwrap().clone(),
        );
        assert_eq!(
            ra[0].0, rb[0].0,
            "the two clients must share a client random"
        );
        assert_ne!(ra[0].1, rb[0].1, "the two secrets must differ");
        assert_ne!(a.theirs_value(), b.theirs_value());
        for (name, p) in [("first", &a), ("second", &b)] {
            let ours = p.ours_value().map_err(|e| format!("{name}: {e}"))?;
            if ours != p.theirs_value() {
                return Err(format!("{name}: the value is not its own client's"));
            }
        }
        Ok(())
    }

    /// rustls hands the hook the exporter secret and nothing else.
    fn check_only_exporter_secret() -> Result<(), String> {
        let mut s = Pair::server(&tls_server(true), Arc::default(), false);
        let mut c = Pair::client(&tls_client(HandshakeLimits::client()));
        for p in [&mut s, &mut c] {
            p.finish().map_err(|e| e.to_string())?;
            let seen = p.capture().seen();
            if seen != [EXPORTER_SECRET] {
                return Err(format!("the hook was handed {seen:?}"));
            }
        }
        Ok(())
    }

    /// `WrongState` at every point before the handshake completes.
    fn check_nothing_before_completion() -> Result<(), String> {
        let mut s = Pair::server(&tls_server(true), Arc::default(), false);
        let mut c = Pair::client(&tls_client(HandshakeLimits::client()));
        for p in [&mut s, &mut c] {
            for _ in 0..16 {
                if !p.done && p.ours_value() != Err(TlsError::WrongState) {
                    return Err("a value before the handshake completed".into());
                }
                if p.turn().map_err(|e| e.to_string())? {
                    break;
                }
            }
            p.ours_value().map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Looks at the capture's memory, not its state: after completion it
    /// holds the 32-byte value and zeros. The suite's hash is SHA-384, so a
    /// 48-byte secret would show past the value.
    fn check_secret_bytes_gone() -> Result<(), String> {
        let mut p = Pair::server(&tls_server(true), Arc::default(), false);
        p.turn().map_err(|e| e.to_string())?;
        let capture = p.capture();
        let before = capture.bytes();
        assert!(before[32..48].iter().any(|b| *b != 0), "not SHA-384");
        p.finish().map_err(|e| e.to_string())?;
        let after = capture.bytes();
        if after[32..].iter().any(|b| *b != 0) || after[..32] == before[..32] {
            return Err("bytes of the secret left behind".into());
        }
        if p.ours_value().map_err(|e| e.to_string())?[..] != after[..32] {
            return Err("the capture holds something other than the value".into());
        }
        Ok(())
    }

    #[test]
    fn test_matches_the_peer_both_ways() {
        check_matches_peer().unwrap();
    }

    #[test]
    fn test_same_client_random_twice_stays_apart() {
        check_isolated().unwrap();
    }

    #[test]
    fn test_hook_is_handed_only_the_exporter_secret() {
        check_only_exporter_secret().unwrap();
    }

    #[test]
    fn test_nothing_before_completion() {
        check_nothing_before_completion().unwrap();
    }

    #[test]
    fn test_planted_shared_hook_is_caught() {
        let _planted = fault::plant(Fault::SharedHook);
        let e = check_isolated().unwrap_err();
        assert!(e.starts_with("first: ") || e.starts_with("second: "), "{e}");
    }

    #[test]
    fn test_planted_hook_taking_traffic_secrets_is_caught() {
        let _planted = fault::plant(Fault::TrafficSecrets);
        let e = check_only_exporter_secret().unwrap_err();
        assert!(e.contains("TRAFFIC_SECRET"), "{e}");
    }

    #[test]
    fn test_planted_early_value_is_caught() {
        let _planted = fault::plant(Fault::EarlyRelease);
        let e = check_nothing_before_completion().unwrap_err();
        assert_eq!(e, "a value before the handshake completed");
    }

    #[test]
    fn test_secret_bytes_gone_after_completion() {
        check_secret_bytes_gone().unwrap();
    }

    #[test]
    fn test_planted_secret_left_behind_is_caught() {
        let _planted = fault::plant(Fault::SecretLeftBehind);
        let e = check_secret_bytes_gone().unwrap_err();
        assert_eq!(e, "bytes of the secret left behind");
    }

    /// The capture is empty: in its state, and in its memory.
    fn check_empty(capture: &Capture) -> Result<(), String> {
        if capture.holds_secret() {
            return Err("the capture still holds the secret".into());
        }
        if capture.holds_value() {
            return Err("the capture still holds the value".into());
        }
        if capture.bytes() != [0; MAX_SECRET] {
            return Err("bytes left in the capture".into());
        }
        Ok(())
    }

    /// A server that has sent its Finished holds the secret; a failure then
    /// wipes it.
    fn check_wiped_when_the_handshake_fails() -> Result<(), String> {
        let mut p = Pair::server(&tls_server(true), Arc::default(), false);
        p.turn().unwrap();
        let capture = p.capture();
        assert!(capture.holds_secret());
        // A record that does not decrypt, in place of the client's Finished.
        let mut garbage = vec![23, 3, 3, 0, 32];
        garbage.extend_from_slice(&[0x5a; 32]);
        let mut out = vec![0u8; MIN_OUTPUT_BUFFER];
        let Ours::Server(s) = &mut p.ours else {
            unreachable!()
        };
        let mut failed = false;
        for _ in 0..4 {
            match s.step(&mut garbage, &mut out) {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(progress) => {
                    let n = progress.consumed;
                    garbage.drain(..n);
                }
            }
        }
        assert!(failed);
        assert_eq!(s.channel_binding(), Err(TlsError::SessionFailed));
        check_empty(&capture)
    }

    fn check_wiped_when_dropped_mid_handshake() -> Result<(), String> {
        let mut p = Pair::server(&tls_server(true), Arc::default(), false);
        p.turn().unwrap();
        let capture = p.capture();
        assert!(capture.holds_secret());
        drop(p);
        check_empty(&capture)
    }

    /// A client whose checks at completion fail keeps nothing: the value was
    /// derived and is wiped with the failure.
    fn check_wiped_when_the_client_fails_at_completion() -> Result<(), String> {
        // site.pem is a leaf and its intermediate.
        let limits = HandshakeLimits {
            max_peer_chain_len: 1,
            ..HandshakeLimits::client()
        };
        let mut p = Pair::client(&tls_client(limits));
        let capture = p.capture();
        assert!(p.finish().is_err());
        assert_eq!(p.ours_value(), Err(TlsError::SessionFailed));
        check_empty(&capture)
    }

    /// The same for a server, whose check at completion fails on a resumed
    /// handshake: the client certificate in the ticket has expired since.
    /// A reload with other client-certificate rules would not do: it ends
    /// resumption (D-125), and the full handshake that follows fails inside
    /// rustls, before there is a value.
    fn check_wiped_when_the_server_fails_at_completion() -> Result<(), String> {
        let server = TlsServer::builder()
            .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
            .unwrap()
            .client_auth(ClientAuth::required(
                TrustAnchors::from_pem(&data("ca.pem")).unwrap(),
            ))
            .channel_binding(true)
            .build()
            .unwrap();
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&data("client.pem"))
                .map(Result::unwrap)
                .collect();
        let not_after = crate::der::parse_certificate(chain[0].as_ref())
            .unwrap()
            .not_after;
        let key = PrivateKeyDer::from_pem_slice(&data("client.key")).unwrap();
        let config = stock_client_builder(build_provider(false), TLS13)
            .with_client_auth_cert(chain, key)
            .unwrap();
        let config = Arc::new(config);
        let mut first = Pair::server_for(&server, connect(Arc::clone(&config)));
        first.finish().unwrap();

        let ahead = not_after
            .duration_since(std::time::SystemTime::now())
            .unwrap()
            .as_secs()
            + 1;
        let mut p = Pair::server_for(&server, connect(config));
        CLOCK_AHEAD.set(ahead);
        let end = p.finish();
        CLOCK_AHEAD.set(0);
        assert_eq!(
            p.theirs.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        assert_eq!(
            end,
            Err(TlsError::PeerCertificateInvalid(
                CertificateProblem::Expired
            ))
        );
        assert_eq!(p.ours_value(), Err(TlsError::SessionFailed));
        check_empty(&p.capture())
    }

    /// TLS 1.2 gives no value, and says why, on both sides.
    fn check_tls12_has_no_value() -> Result<(), String> {
        let config = stock_client_config(build_provider(false), TLS12, Arc::default());
        let mut s = Pair::server_for(&tls_server(true), connect(Arc::new(config)));
        let mut c = Pair::client_over(&tls_client(HandshakeLimits::client()), TLS12);
        for p in [&mut s, &mut c] {
            p.finish().map_err(|e| e.to_string())?;
            let expected = Err(TlsError::ChannelBindingUnavailable(
                BindingUnavailable::Tls12,
            ));
            if p.ours_value() != expected {
                return Err(format!("TLS 1.2 gave {:?}", p.ours_value()));
            }
            check_empty(&p.capture())?;
        }
        Ok(())
    }

    /// A key log that wants one label and no other.
    #[derive(Debug, Default)]
    struct Choosy(Mutex<Vec<String>>);

    impl rustls::KeyLog for Choosy {
        fn will_log(&self, label: &str) -> bool {
            label == "CLIENT_TRAFFIC_SECRET_0"
        }

        fn log(&self, label: &str, _: &[u8], _: &[u8]) {
            self.0.lock().unwrap().push(label.to_owned());
        }
    }

    /// The configuration's own key log gets the labels it says yes to, and
    /// not the exporter secret the capture asked for.
    fn check_inner_log_gets_what_it_asked_for() -> Result<(), String> {
        use rustls::KeyLog as _;
        let inner = Arc::new(Choosy::default());
        let c = Capture::new(Arc::clone(&inner) as Arc<dyn rustls::KeyLog>);
        assert!(c.will_log(EXPORTER_SECRET) && c.will_log("CLIENT_TRAFFIC_SECRET_0"));
        assert!(!c.will_log("SERVER_TRAFFIC_SECRET_0"));
        c.log("CLIENT_TRAFFIC_SECRET_0", &[0; 32], &[1; 48]);
        c.log(EXPORTER_SECRET, &[0; 32], &[2; 48]);
        let got = inner.0.lock().unwrap().clone();
        if got != ["CLIENT_TRAFFIC_SECRET_0"] {
            return Err(format!("the key log got {got:?}"));
        }
        if !c.holds_secret() {
            return Err("the capture missed its secret".into());
        }
        Ok(())
    }

    /// Shares its first group only.
    #[derive(Debug)]
    struct ShareFirst;

    impl KeyShareSelector for ShareFirst {
        fn select_key_shares(
            &self,
            _: Option<usize>,
            _: &[&'static dyn SupportedKxGroup],
        ) -> KeyShareSelection {
            KeyShareSelection::new().with(0)
        }
    }

    /// The copy is made from what the group choice picked (D-165): a client
    /// that shares its first classic group and lists P-384 after it is
    /// answered on that share. rustls with the full configuration would ask
    /// again for P-384.
    fn check_binds_what_the_group_choice_picked() -> Result<(), String> {
        let first = if cfg!(feature = "fips") {
            N::secp256r1
        } else {
            N::X25519
        };
        let mut provider = build_provider(false);
        let all = provider.kx_groups.clone();
        provider.kx_groups = [first, N::secp384r1]
            .iter()
            .map(|&n| *all.iter().find(|g| g.name() == n).unwrap())
            .collect();
        let mut config = stock_client_config(provider, TLS13, Arc::default());
        config.kx_selector = &ShareFirst;
        let mut p = Pair::server_for(&tls_server(true), connect(Arc::new(config)));
        p.finish().map_err(|e| e.to_string())?;
        if p.ours_value().map_err(|e| e.to_string())? != p.theirs_value() {
            return Err("the value differs from the peer's".into());
        }
        let Ours::Server(s) = &p.ours else {
            unreachable!()
        };
        match s.info().unwrap().kind {
            HandshakeKind::Full => Ok(()),
            kind => Err(format!("{kind:?}: not the group choice's configuration")),
        }
    }

    /// Fixed values for `derive`, computed with an HKDF written from RFC 5869
    /// and RFC 8446 outside this crate and outside rustls: the secret, and
    /// the channel binding. The first secret is the exporter master secret of
    /// the handshake in RFC 8448 section 3.
    const VECTORS: [(&str, &str); 3] = [
        (
            "fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50",
            "e3b0946bf2f4668144f22872e0afd51dc9608638c6f9b2584b98c6cd3a4affad",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "34a93b1dd3c2b63ebc1bced0d7d37ade4e53c057e4d368578a5bef73771e2a1b",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f",
            "611c8f80782a86df99c005b09cafa11d5c3ef90ffcfbaa44cd1eda33d03ccdee",
        ),
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Every suite of each provider against the vectors of its hash length.
    fn check_fixed_vectors() -> Result<(), String> {
        for base in providers() {
            let mut checked = 0;
            for suite in &base.cipher_suites {
                let rustls::SupportedCipherSuite::Tls13(suite) = suite else {
                    continue;
                };
                for (secret, expected) in VECTORS {
                    let secret = unhex(secret);
                    if secret.len() != suite.common.hash_provider.output_len() {
                        continue;
                    }
                    let got = derive(suite, &secret).unwrap();
                    if got[..] != unhex(expected)[..] {
                        return Err(format!("{:?}: {:02x?}", suite.common.suite, *got));
                    }
                    checked += 1;
                }
            }
            // AES-128-GCM with SHA-256 (two) and AES-256-GCM with SHA-384.
            assert!(checked >= 3, "{checked}");
        }
        Ok(())
    }

    #[test]
    fn test_secret_wiped_when_the_handshake_fails() {
        check_wiped_when_the_handshake_fails().unwrap();
    }

    #[test]
    fn test_secret_wiped_when_the_session_is_dropped_mid_handshake() {
        check_wiped_when_dropped_mid_handshake().unwrap();
    }

    #[test]
    fn test_value_wiped_when_the_client_fails_at_completion() {
        check_wiped_when_the_client_fails_at_completion().unwrap();
    }

    #[test]
    fn test_value_wiped_when_the_server_fails_at_completion() {
        check_wiped_when_the_server_fails_at_completion().unwrap();
    }

    #[test]
    fn test_tls12_has_no_value() {
        check_tls12_has_no_value().unwrap();
    }

    #[test]
    fn test_inner_log_gets_what_it_asked_for() {
        check_inner_log_gets_what_it_asked_for().unwrap();
    }

    #[test]
    fn test_binds_what_the_group_choice_picked() {
        check_binds_what_the_group_choice_picked().unwrap();
    }

    #[test]
    fn test_derive_fixed_vectors() {
        check_fixed_vectors().unwrap();
    }

    #[test]
    fn test_planted_failure_keeping_bytes_is_caught() {
        let _planted = fault::plant(Fault::FailureKeepsBytes);
        // Which of the two it holds shows where the failure came: before the
        // handshake completed, or after the value was made.
        assert_eq!(
            check_wiped_when_the_handshake_fails().unwrap_err(),
            "the capture still holds the secret"
        );
        for check in [
            check_wiped_when_the_client_fails_at_completion,
            check_wiped_when_the_server_fails_at_completion,
        ] {
            assert_eq!(check().unwrap_err(), "the capture still holds the value");
        }
    }

    #[test]
    fn test_planted_drop_keeping_bytes_is_caught() {
        let _planted = fault::plant(Fault::DropKeepsBytes);
        assert_eq!(
            check_wiped_when_dropped_mid_handshake().unwrap_err(),
            "the capture still holds the secret"
        );
    }

    #[test]
    fn test_planted_tls12_value_is_caught() {
        let _planted = fault::plant(Fault::Tls12Value);
        let e = check_tls12_has_no_value().unwrap_err();
        assert!(e.starts_with("TLS 1.2 gave Ok("), "{e}");
    }

    #[test]
    fn test_planted_second_secret_is_caught() {
        let _planted = fault::plant(Fault::SecondSecretReplaces);
        let e = check_second_or_oversized_secret_wipes().unwrap_err();
        assert_eq!(e, "the capture still holds the secret");
    }

    #[test]
    fn test_planted_unasked_forwarding_is_caught() {
        let _planted = fault::plant(Fault::ForwardsUnasked);
        let e = check_inner_log_gets_what_it_asked_for().unwrap_err();
        assert!(e.contains(EXPORTER_SECRET), "{e}");
    }

    #[test]
    fn test_planted_full_configuration_is_caught() {
        let _planted = fault::plant(Fault::BindsFullConfig);
        let e = check_binds_what_the_group_choice_picked().unwrap_err();
        assert!(e.starts_with("FullWithHelloRetry"), "{e}");
    }

    #[test]
    fn test_planted_wrong_label_is_caught() {
        let _planted = fault::plant(Fault::WrongLabel);
        check_fixed_vectors().unwrap_err();
    }

    /// A client gets the exporter secret only in the step that completes the
    /// handshake, so dropped before that it holds nothing, and its capture
    /// takes nothing afterwards.
    #[test]
    fn test_client_dropped_mid_handshake_holds_nothing() {
        use rustls::KeyLog as _;
        let mut p = Pair::client(&tls_client(HandshakeLimits::client()));
        p.turn().unwrap();
        let capture = p.capture();
        assert!(!capture.holds_secret() && !capture.holds_value());
        drop(p);
        capture.log(EXPORTER_SECRET, &[0; 32], &[9; 48]);
        assert!(!capture.holds_secret() && !capture.holds_value());
        assert_eq!(capture.bytes(), [0; MAX_SECRET]);
    }

    /// One exporter secret per connection: a second one, or one longer than
    /// any TLS 1.3 hash, leaves the capture wiped for good.
    fn check_second_or_oversized_secret_wipes() -> Result<(), String> {
        use rustls::KeyLog as _;
        let log = |c: &Capture, label: &str, secret: &[u8]| c.log(label, &[0; 32], secret);
        let c = Capture::new(Arc::new(rustls::NoKeyLog));
        log(&c, "CLIENT_TRAFFIC_SECRET_0", &[8; 48]);
        assert!(!c.holds_secret());
        assert_eq!(c.bytes(), [0; MAX_SECRET]);
        log(&c, EXPORTER_SECRET, &[1; 48]);
        assert!(c.holds_secret());
        for again in [[1; 48], [2; 48]] {
            log(&c, EXPORTER_SECRET, &again);
            check_empty(&c)?;
        }
        let c = Capture::new(Arc::new(rustls::NoKeyLog));
        log(&c, EXPORTER_SECRET, &[1; MAX_SECRET + 1]);
        check_empty(&c)
    }

    #[test]
    fn test_second_or_oversized_secret_wipes_the_capture() {
        check_second_or_oversized_secret_wipes().unwrap();
    }

    #[test]
    fn test_after_completion_only_the_value_is_kept() {
        let mut p = Pair::server(&tls_server(true), Arc::default(), false);
        p.finish().unwrap();
        let capture = p.capture();
        assert!(!capture.holds_secret() && capture.holds_value());
    }

    #[test]
    fn test_off_by_default_no_capture() {
        let mut p = Pair::server(&tls_server(false), Arc::default(), false);
        p.finish().unwrap();
        let Ours::Server(s) = &p.ours else {
            unreachable!()
        };
        assert!(s.capture().is_none());
        assert_eq!(
            s.channel_binding(),
            Err(TlsError::ChannelBindingUnavailable(BindingUnavailable::Off))
        );
    }

    /// The derivation against rustls's own exporter, on stock rustls
    /// connections, for every TLS 1.3 suite of each provider in the build.
    #[test]
    fn test_derive_matches_rustls_exporter_every_suite_and_provider() {
        let mut checked = 0;
        for base in providers() {
            let suites: Vec<_> = base
                .cipher_suites
                .iter()
                .filter_map(|s| match s {
                    rustls::SupportedCipherSuite::Tls13(t) => Some(*t),
                    rustls::SupportedCipherSuite::Tls12(_) => None,
                })
                .collect();
            for suite in suites {
                let mut p = base.clone();
                p.cipher_suites = vec![rustls::SupportedCipherSuite::Tls13(suite)];
                let log = Arc::new(Recorder::default());
                let client = stock_client(p.clone(), Arc::clone(&log));
                let server: rustls::Connection =
                    rustls::ServerConnection::new(stock_server_config(p, TLS13))
                        .unwrap()
                        .into();
                let (client, _server) = pump_stock(client, server);
                let secret = log.0.lock().unwrap()[0].1.clone();
                let ours = derive(suite, &secret).unwrap();
                let theirs = client
                    .export_keying_material([0u8; 32], LABEL, None)
                    .unwrap();
                assert_eq!(*ours, theirs, "{:?}", suite.common.suite);
                checked += 1;
            }
        }
        assert!(checked >= 2);
    }

    /// The build's provider, and ring as well when both are built.
    fn providers() -> Vec<rustls::crypto::CryptoProvider> {
        let base = crate::provider::parts().unwrap().base;
        #[cfg(all(feature = "ring", feature = "aws-lc", not(feature = "fips")))]
        {
            #[allow(deprecated, reason = "ring has no post-quantum groups; see D-160")]
            let ring = rustls::crypto::ring::default_provider();
            vec![base, ring]
        }
        #[cfg(not(all(feature = "ring", feature = "aws-lc", not(feature = "fips"))))]
        vec![base]
    }

    #[test]
    fn test_derive_refuses_a_secret_of_the_wrong_length() {
        let base = crate::provider::parts().unwrap().base;
        let suite = base
            .cipher_suites
            .iter()
            .find_map(|s| match s {
                rustls::SupportedCipherSuite::Tls13(t) => Some(*t),
                rustls::SupportedCipherSuite::Tls12(_) => None,
            })
            .unwrap();
        assert!(derive(suite, &[1u8; 31]).is_none());
        assert!(derive(suite, &[]).is_none());
    }

    fn pump_stock(
        mut c: rustls::Connection,
        mut s: rustls::Connection,
    ) -> (rustls::Connection, rustls::Connection) {
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                s.read_tls(&mut rd).unwrap();
            }
            s.process_new_packets().unwrap();
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                c.read_tls(&mut rd).unwrap();
            }
            c.process_new_packets().unwrap();
            if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() {
                break;
            }
        }
        (c, s)
    }
}
