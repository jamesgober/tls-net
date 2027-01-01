//! RFC 9266 `tls-exporter` channel binding (D-163): the value a tls-net
//! session gives is the value a stock rustls peer exports, as server and as
//! client, on every TLS 1.3 suite; a resumed session, a HelloRetryRequest,
//! and a client asking for early data each get their own; TLS 1.2, a session
//! without the switch, and a call before completion are refused.

#![cfg(any(feature = "aws-lc", feature = "ring"))]

mod common;

use std::sync::Arc;

use common::{data, stock_provider};
use rustls::NamedGroup as N;
use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tls_net::{
    BindingUnavailable, CipherSuite, ClientAuth, Event, Group, HandshakeKind, KeySource, Policy,
    SessionState, TlsClient, TlsError, TlsServer, TrustAnchors, Version,
};

const LABEL: &[u8] = b"EXPORTER-Channel-Binding";

/// The TLS 1.3 suites of the build: ChaCha20-Poly1305 is not approved in a
/// FIPS build.
fn tls13_suites() -> Vec<CipherSuite> {
    let mut v = vec![
        CipherSuite::Tls13Aes128GcmSha256,
        CipherSuite::Tls13Aes256GcmSha384,
    ];
    if !cfg!(feature = "fips") {
        v.push(CipherSuite::Tls13ChaCha20Poly1305Sha256);
    }
    v
}

fn server_with(policy: Policy, on: bool) -> TlsServer {
    TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .policy(policy)
        .channel_binding(on)
        .build()
        .unwrap()
}

fn server(on: bool) -> TlsServer {
    server_with(Policy::compatible(), on)
}

fn client_with(policy: Policy, on: bool) -> TlsClient {
    TlsClient::builder()
        .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .policy(policy)
        .channel_binding(on)
        .resumption(0)
        .build()
        .unwrap()
}

fn stock_client_config(early_data: bool) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&data("ca.pem")) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(stock_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.enable_early_data = early_data;
    Arc::new(config)
}

/// The build's first classic group: P-256 in a FIPS build (D-095).
const CLASSIC: N = if cfg!(feature = "fips") {
    N::secp256r1
} else {
    N::X25519
};

/// Shares the group at this position only.
#[derive(Debug)]
struct ShareAt(usize);

impl KeyShareSelector for ShareAt {
    fn select_key_shares(
        &self,
        _: Option<usize>,
        _: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        KeyShareSelection::new().with(self.0)
    }
}

static FIRST: ShareAt = ShareAt(0);
static SECOND: ShareAt = ShareAt(1);

/// A stock client without post-quantum that lists `groups` and shares one:
/// the server answers it from a copy of its configuration with that group
/// alone (D-165).
fn classic_client_config(
    groups: &[N],
    shares: &'static ShareAt,
    client_cert: bool,
) -> rustls::ClientConfig {
    let mut provider = stock_provider();
    let all = provider.kx_groups.clone();
    provider.kx_groups = groups
        .iter()
        .map(|&n| *all.iter().find(|g| g.name() == n).unwrap())
        .collect();
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&data("ca.pem")) {
        roots.add(c.unwrap()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut config = if client_cert {
        let chain = CertificateDer::pem_slice_iter(&data("client.pem"))
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&data("client.key")).unwrap();
        builder.with_client_auth_cert(chain, key).unwrap()
    } else {
        builder.with_no_client_auth()
    };
    config.kx_selector = shares;
    config
}

fn stock_client(config: &Arc<rustls::ClientConfig>) -> rustls::Connection {
    let name = ServerName::try_from("localhost").unwrap();
    rustls::ClientConnection::new(Arc::clone(config), name)
        .unwrap()
        .into()
}

fn stock_server(versions: &[&'static rustls::SupportedProtocolVersion]) -> rustls::Connection {
    let certs = CertificateDer::pem_slice_iter(&data("site.pem"))
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&data("site.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(stock_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    rustls::ServerConnection::new(Arc::new(config))
        .unwrap()
        .into()
}

fn exported(c: &rustls::Connection) -> [u8; 32] {
    c.export_keying_material([0u8; 32], LABEL, None).unwrap()
}

/// Either tls-net session.
trait Ours {
    fn step_once(&mut self, input: &mut Vec<u8>, out: &mut [u8])
    -> Result<(usize, bool), TlsError>;
    fn binding(&self) -> Result<[u8; 32], TlsError>;
}

macro_rules! ours_impl {
    ($t:ty) => {
        impl Ours for $t {
            fn step_once(
                &mut self,
                input: &mut Vec<u8>,
                out: &mut [u8],
            ) -> Result<(usize, bool), TlsError> {
                let mut written = 0;
                let mut complete = false;
                loop {
                    let p = self.step(input, &mut out[written..])?;
                    let (consumed, w) = (p.consumed, p.written);
                    complete |= p.event == Event::HandshakeComplete;
                    let idle = p.event == Event::NeedInput;
                    input.drain(..consumed);
                    written += w;
                    if idle && consumed == 0 && w == 0 {
                        return Ok((written, complete));
                    }
                }
            }
            fn binding(&self) -> Result<[u8; 32], TlsError> {
                self.channel_binding()
            }
        }
    };
}
ours_impl!(tls_net::ServerSession);
ours_impl!(tls_net::ClientSession);

/// Runs a tls-net session against a stock rustls connection to the end of
/// the handshake, checking on the way that no value comes out early.
fn run<S: Ours>(ours: &mut S, theirs: &mut rustls::Connection) -> Result<(), TlsError> {
    let (mut to_ours, mut out) = (Vec::new(), vec![0u8; 64 * 1024]);
    let mut done = false;
    for _ in 0..16 {
        if !done {
            assert!(matches!(ours.binding(), Err(TlsError::WrongState)));
        }
        while theirs.wants_write() {
            theirs.write_tls(&mut to_ours).unwrap();
        }
        let (written, complete) = ours.step_once(&mut to_ours, &mut out)?;
        done |= complete;
        let mut rd = &out[..written];
        while !rd.is_empty() {
            theirs.read_tls(&mut rd).unwrap();
        }
        theirs
            .process_new_packets()
            .map_err(|_| TlsError::PeerMisbehaved)?;
        if done && !theirs.is_handshaking() && !theirs.wants_write() {
            return Ok(());
        }
    }
    panic!("the handshake neither completed nor failed")
}

/// Runs two tls-net sessions against each other to the end of the handshake.
fn pair(s: &mut tls_net::ServerSession, c: &mut tls_net::ClientSession) {
    let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
    let mut out = vec![0u8; 64 * 1024];
    let (mut s_done, mut c_done) = (false, false);
    for _ in 0..16 {
        let (w, done) = c.step_once(&mut to_c, &mut out).unwrap();
        c_done |= done;
        to_s.extend_from_slice(&out[..w]);
        let (w, done) = s.step_once(&mut to_s, &mut out).unwrap();
        s_done |= done;
        to_c.extend_from_slice(&out[..w]);
        if s_done && c_done && to_s.is_empty() && to_c.is_empty() {
            return;
        }
    }
    panic!("the handshake did not complete");
}

#[test]
fn test_server_matches_a_stock_client_on_every_tls13_suite() {
    let config = stock_client_config(false);
    for suite in tls13_suites() {
        let policy = Policy::modern().cipher_suites(&[suite]).unwrap();
        let srv = server_with(policy, true);
        let mut s = srv.accept().unwrap();
        let mut c = stock_client(&config);
        run(&mut s, &mut c).unwrap();
        assert_eq!(s.info().unwrap().cipher_suite, suite);
        assert_eq!(s.channel_binding().unwrap(), exported(&c), "{suite:?}");
    }
}

#[test]
fn test_client_matches_a_stock_server_on_every_tls13_suite() {
    for suite in tls13_suites() {
        let policy = Policy::modern().cipher_suites(&[suite]).unwrap();
        let cl = client_with(policy, true);
        let mut c = cl.connect("localhost").unwrap();
        let mut s = stock_server(&[&rustls::version::TLS13]);
        run(&mut c, &mut s).unwrap();
        assert_eq!(c.info().unwrap().cipher_suite, suite);
        assert_eq!(c.channel_binding().unwrap(), exported(&s), "{suite:?}");
    }
}

#[test]
fn test_both_tls_net_ends_agree_and_each_connection_differs() {
    let srv = server(true);
    let cl = client_with(Policy::client_default(), true);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let (mut s, mut c) = (srv.accept().unwrap(), cl.connect("localhost").unwrap());
        pair(&mut s, &mut c);
        let v = s.channel_binding().unwrap();
        assert_eq!(v, c.channel_binding().unwrap());
        assert_ne!(v, [0u8; 32]);
        seen.push(v);
    }
    assert_ne!(seen[0], seen[1]);
}

#[test]
fn test_hello_retry_request_gets_the_right_value() {
    let policy = Policy::compatible().groups(&[Group::Secp256r1]).unwrap();
    let srv = server_with(policy, true);
    let mut s = srv.accept().unwrap();
    let mut c = stock_client(&stock_client_config(false));
    run(&mut s, &mut c).unwrap();
    assert_eq!(s.info().unwrap().kind, HandshakeKind::FullWithHelloRetry);
    assert_eq!(s.channel_binding().unwrap(), exported(&c));
}

#[test]
fn test_resumed_session_gets_its_own_value() {
    let srv = server(true);
    let config = stock_client_config(false);
    let mut values = Vec::new();
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let mut s = srv.accept().unwrap();
        let mut c = stock_client(&config);
        run(&mut s, &mut c).unwrap();
        assert_eq!(s.info().unwrap().kind, kind);
        let v = s.channel_binding().unwrap();
        assert_eq!(v, exported(&c));
        values.push(v);
    }
    assert_ne!(values[0], values[1]);
}

/// With the server's own group choice (D-165): the connection's copy is made
/// from the one-group configuration the hello chose, and the value is still
/// the client's. The second connection resumes the first one's session on
/// another group and gets a value of its own.
#[test]
fn test_value_with_the_group_choice_and_across_two_groups() {
    let srv = server(true);
    let first = classic_client_config(&[CLASSIC, N::secp384r1], &FIRST, false);
    // A clone: rustls resumes only under the same verifier.
    let mut second = first.clone();
    second.kx_selector = &SECOND;
    let mut values = Vec::new();
    for (config, group, kind) in [
        (first, CLASSIC, HandshakeKind::Full),
        (second, N::secp384r1, HandshakeKind::Resumed),
    ] {
        let mut s = srv.accept().unwrap();
        let mut c = stock_client(&Arc::new(config));
        run(&mut s, &mut c).unwrap();
        let info = s.info().unwrap();
        assert_eq!(info.group, Group::from_wire(u16::from(group)));
        assert_eq!(info.kind, kind);
        let v = s.channel_binding().unwrap();
        assert_eq!(v, exported(&c));
        values.push(v);
    }
    assert_ne!(values[0], values[1]);
}

/// A retry for a group of a two-group policy: one connection, one capture,
/// the client's value.
#[cfg(not(feature = "fips"))]
#[test]
fn test_retry_with_the_group_choice_gets_the_right_value() {
    let policy = Policy::compatible()
        .groups(&[Group::Secp256r1, Group::Secp384r1])
        .unwrap();
    let srv = server_with(policy, true);
    let config = classic_client_config(&[N::X25519, N::secp256r1, N::secp384r1], &FIRST, false);
    let mut s = srv.accept().unwrap();
    let mut c = stock_client(&Arc::new(config));
    run(&mut s, &mut c).unwrap();
    let info = s.info().unwrap();
    assert_eq!(info.kind, HandshakeKind::FullWithHelloRetry);
    assert_eq!(info.group, Some(Group::Secp384r1));
    assert_eq!(s.channel_binding().unwrap(), exported(&c));
}

/// The connection's own copy still demands the client certificate: with one
/// the client is verified and the value is right; without one the handshake
/// fails and there is no value.
#[test]
fn test_client_certificate_still_demanded() {
    let ca = TrustAnchors::from_pem(&data("ca.pem")).unwrap();
    let srv = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .client_auth(ClientAuth::required(ca))
        .channel_binding(true)
        .build()
        .unwrap();
    let groups = [CLASSIC, N::secp384r1];
    let mut s = srv.accept().unwrap();
    let mut c = stock_client(&Arc::new(classic_client_config(&groups, &FIRST, true)));
    run(&mut s, &mut c).unwrap();
    assert!(s.info().unwrap().peer_verified);
    assert_eq!(s.channel_binding().unwrap(), exported(&c));

    let mut s = srv.accept().unwrap();
    let mut c = stock_client(&Arc::new(classic_client_config(&groups, &FIRST, false)));
    assert!(run(&mut s, &mut c).is_err());
    assert_eq!(s.channel_binding(), Err(TlsError::SessionFailed));
}

/// A tls-net client resumes with channel binding on: its per-connection
/// copy keeps the client's verifier and session store, so rustls accepts
/// the stored session, and the resumed value is new.
#[test]
fn test_tls_net_client_resumes_with_its_own_value() {
    let srv = server(true);
    let cl = TlsClient::builder()
        .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .channel_binding(true)
        .build()
        .unwrap();
    let mut values = Vec::new();
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let (mut s, mut c) = (srv.accept().unwrap(), cl.connect("localhost").unwrap());
        pair(&mut s, &mut c);
        assert_eq!(c.info().unwrap().kind, kind);
        let v = c.channel_binding().unwrap();
        assert_eq!(v, s.channel_binding().unwrap());
        values.push(v);
    }
    assert_ne!(values[0], values[1]);
}

/// A client that asks for early data on resumption: the server takes none,
/// and the value is the one the client exports (RFC 9266 uses the exporter
/// master secret, never the early one).
#[test]
fn test_early_data_asked_for_and_not_taken() {
    let srv = server(true);
    let config = stock_client_config(true);
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let mut s = srv.accept().unwrap();
        let mut c = stock_client(&config);
        run(&mut s, &mut c).unwrap();
        let info = s.info().unwrap();
        assert_eq!(info.kind, kind);
        assert!(!info.early_data_accepted);
        assert_eq!(s.channel_binding().unwrap(), exported(&c));
    }
}

#[test]
fn test_tls12_is_unavailable_on_both_sides() {
    let srv = server_with(
        Policy::compatible().versions(&[Version::Tls12]).unwrap(),
        true,
    );
    let mut s = srv.accept().unwrap();
    let mut c = stock_client(&stock_client_config(false));
    run(&mut s, &mut c).unwrap();
    assert_eq!(s.info().unwrap().version, Version::Tls12);
    let refused = Err(TlsError::ChannelBindingUnavailable(
        BindingUnavailable::Tls12,
    ));
    assert_eq!(s.channel_binding(), refused);

    let cl = client_with(Policy::client_default(), true);
    let mut c = cl.connect("localhost").unwrap();
    let mut theirs = stock_server(&[&rustls::version::TLS12]);
    run(&mut c, &mut theirs).unwrap();
    assert_eq!(c.channel_binding(), refused);
}

#[test]
fn test_off_by_default_on_both_sides() {
    let srv = server(false);
    let cl = client_with(Policy::client_default(), false);
    let (mut s, mut c) = (srv.accept().unwrap(), cl.connect("localhost").unwrap());
    let off = Err(TlsError::ChannelBindingUnavailable(BindingUnavailable::Off));
    assert_eq!(s.channel_binding(), off);
    pair(&mut s, &mut c);
    for r in [s.channel_binding(), c.channel_binding()] {
        assert_eq!(r, off);
        assert_eq!(r.unwrap_err().code(), 49);
    }
}

/// The value belongs to the connection, not to its current keys: a key
/// update, and the close of either side, leave it as it was.
#[test]
fn test_value_stays_after_a_key_update_and_after_close() {
    fn check<S: Ours + common::Side>(ours: &mut S, theirs: &mut rustls::Connection) {
        use std::io::Write;
        run(ours, theirs).unwrap();
        let value = ours.binding().unwrap();
        assert_eq!(value, exported(theirs));

        let (mut to_ours, mut out) = (Vec::new(), vec![0u8; 64 * 1024]);
        theirs.refresh_traffic_keys().unwrap();
        theirs.writer().write_all(b"under new keys").unwrap();
        while theirs.wants_write() {
            theirs.write_tls(&mut to_ours).unwrap();
        }
        ours.step_once(&mut to_ours, &mut out).unwrap();
        assert!(to_ours.is_empty());
        assert_eq!(ours.binding().unwrap(), value);
        assert_eq!(exported(theirs), value);

        ours.close(&mut out).unwrap();
        assert_eq!(ours.binding().unwrap(), value);
        theirs.send_close_notify();
        while theirs.wants_write() {
            theirs.write_tls(&mut to_ours).unwrap();
        }
        for _ in 0..8 {
            if ours.state() == SessionState::Closed {
                break;
            }
            let consumed = ours.step(&mut to_ours, &mut out).unwrap().consumed;
            to_ours.drain(..consumed);
        }
        assert_eq!(ours.state(), SessionState::Closed);
        assert_eq!(ours.binding().unwrap(), value);
    }

    let mut s = server(true).accept().unwrap();
    check(&mut s, &mut stock_client(&stock_client_config(false)));
    let cl = client_with(Policy::client_default(), true);
    let mut c = cl.connect("localhost").unwrap();
    check(&mut c, &mut stock_server(&[&rustls::version::TLS13]));
}

#[test]
fn test_before_completion_and_after_failure() {
    let srv = server(true);
    let cl = client_with(Policy::client_default(), true);
    let (s, c) = (srv.accept().unwrap(), cl.connect("localhost").unwrap());
    assert_eq!(s.channel_binding(), Err(TlsError::WrongState));
    assert_eq!(c.channel_binding(), Err(TlsError::WrongState));

    let mut s = srv.accept().unwrap();
    let mut junk = b"GET / HTTP/1.1\r\n\r\n".to_vec();
    let mut out = vec![0u8; 64 * 1024];
    assert!(s.step(&mut junk, &mut out).is_err());
    assert_eq!(s.channel_binding(), Err(TlsError::SessionFailed));
}

/// A reload cannot turn channel binding off: it belongs to the server.
#[test]
fn test_reload_keeps_channel_binding() {
    let srv = server(true);
    let next = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap();
    srv.reload_handle().publish(next).unwrap();
    let cl = client_with(Policy::client_default(), true);
    let (mut s, mut c) = (srv.accept().unwrap(), cl.connect("localhost").unwrap());
    pair(&mut s, &mut c);
    assert_eq!(s.channel_binding().unwrap(), c.channel_binding().unwrap());
}

#[test]
fn test_stream_over_tcp_both_ends_agree() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = server(true);
    let t = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        srv.accept_stream(tcp).unwrap().channel_binding().unwrap()
    });
    let cl = client_with(Policy::client_default(), true);
    let tcp = std::net::TcpStream::connect(addr).unwrap();
    let ours = cl
        .connect_stream("localhost", tcp)
        .unwrap()
        .channel_binding()
        .unwrap();
    assert_eq!(ours, t.join().unwrap());
}

/// With a key log sink as well: the sink still gets what it asks for, and
/// the value is unchanged.
#[cfg(all(feature = "dangerous-keylog", not(feature = "fips")))]
#[test]
fn test_with_a_key_log_sink_too() {
    use std::sync::Mutex;

    #[derive(Default)]
    struct Sink(Mutex<Vec<String>>);
    impl tls_net::KeyLogSink for Sink {
        fn log(&self, label: &str, _: &[u8], _: &[u8]) {
            self.0.lock().unwrap().push(label.to_owned());
        }
    }

    let sink = Arc::new(Sink::default());
    let srv = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .channel_binding(true)
        .dangerous_key_log(Arc::clone(&sink) as Arc<dyn tls_net::KeyLogSink>)
        .build()
        .unwrap();
    let mut s = srv.accept().unwrap();
    let mut c = stock_client(&stock_client_config(false));
    run(&mut s, &mut c).unwrap();
    assert_eq!(s.channel_binding().unwrap(), exported(&c));
    let has = |l: &str| sink.0.lock().unwrap().iter().any(|x| x == l);
    assert!(has("EXPORTER_SECRET") && has("SERVER_TRAFFIC_SECRET_0"));

    // The same on a client.
    sink.0.lock().unwrap().clear();
    let cl = TlsClient::builder()
        .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .channel_binding(true)
        .dangerous_key_log(Arc::clone(&sink) as Arc<dyn tls_net::KeyLogSink>)
        .build()
        .unwrap();
    let mut c = cl.connect("localhost").unwrap();
    let mut theirs = stock_server(&[&rustls::version::TLS13]);
    run(&mut c, &mut theirs).unwrap();
    assert_eq!(c.channel_binding().unwrap(), exported(&theirs));
    assert!(has("EXPORTER_SECRET") && has("SERVER_TRAFFIC_SECRET_0"));
}
