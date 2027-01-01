//! Key shares after rustls 0.23.49 (D-164, D-165): a tls-net client against
//! stock rustls servers with only X25519 and with P-384 first, and stock
//! rustls clients shaped like OpenSSL and Go against a tls-net server.

#![cfg(any(feature = "aws-lc", feature = "ring"))]

mod common;

use std::sync::Arc;

use common::data;
use rustls::NamedGroup as N;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tls_net::{Event, Group, HandshakeKind, KeySource, Policy, TlsClient, TlsError, TlsServer};

/// The build's provider, as a stock rustls peer would have it.
fn base() -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "aws-lc")]
    let p = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(not(feature = "aws-lc"))]
    #[allow(deprecated, reason = "ring has no post-quantum groups; see D-160")]
    let p = rustls::crypto::ring::default_provider();
    p
}

fn kx(name: N) -> &'static dyn SupportedKxGroup {
    #[cfg(feature = "aws-lc")]
    let all = rustls::crypto::aws_lc_rs::ALL_KX_GROUPS;
    #[cfg(not(feature = "aws-lc"))]
    let all = rustls::crypto::ring::ALL_KX_GROUPS;
    *all.iter().find(|g| g.name() == name).unwrap()
}

fn stock_server(groups: &[N]) -> rustls::ServerConnection {
    let mut provider = base();
    provider.kx_groups = groups.iter().map(|&n| kx(n)).collect();
    let certs = CertificateDer::pem_slice_iter(&data("site.pem"))
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&data("site.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    rustls::ServerConnection::new(Arc::new(config)).unwrap()
}

/// Sends key shares for the groups at these positions.
#[derive(Debug)]
struct Share(&'static [usize]);

impl rustls::client::KeyShareSelector for Share {
    fn select_key_shares(
        &self,
        _: Option<usize>,
        _: &[&'static dyn SupportedKxGroup],
    ) -> rustls::client::KeyShareSelection {
        self.0
            .iter()
            .fold(rustls::client::KeyShareSelection::new(), |s, &i| s.with(i))
    }
}

static FIRST: Share = Share(&[0]);
#[cfg(all(feature = "aws-lc", not(feature = "fips")))]
static FIRST_TWO: Share = Share(&[0, 1]);

fn stock_client(groups: &[N], shares: &'static Share) -> rustls::ClientConnection {
    let mut provider = base();
    provider.kx_groups = groups.iter().map(|&n| kx(n)).collect();
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&data("ca.pem")) {
        roots.add(c.unwrap()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.kx_selector = shares;
    let name = ServerName::try_from("localhost").unwrap();
    rustls::ClientConnection::new(Arc::new(config), name).unwrap()
}

fn tls_net_client(post_quantum: bool) -> TlsClient {
    TlsClient::builder()
        .trust(tls_net::TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .policy(Policy::client_default().allow_post_quantum(post_quantum))
        .resumption(0)
        .build()
        .unwrap()
}

fn tls_net_server() -> TlsServer {
    TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .build()
        .unwrap()
}

/// Either tls-net session.
trait Step {
    fn step_once(&mut self, input: &mut Vec<u8>, out: &mut [u8])
    -> Result<(usize, bool), TlsError>;
}

macro_rules! step_impl {
    ($t:ty) => {
        impl Step for $t {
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
        }
    };
}
step_impl!(tls_net::ServerSession);
step_impl!(tls_net::ClientSession);

/// Runs a tls-net session against a stock rustls connection to the end of
/// the handshake; the stock side's handshake kind.
fn run<S: Step, C>(
    ours: &mut S,
    theirs: &mut rustls::ConnectionCommon<C>,
) -> Result<rustls::HandshakeKind, TlsError> {
    let (mut to_ours, mut out) = (Vec::new(), vec![0u8; 64 * 1024]);
    let mut done = false;
    for _ in 0..16 {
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
            return Ok(theirs.handshake_kind().unwrap());
        }
    }
    panic!("the handshake neither completed nor failed")
}

fn group_of<C>(c: &rustls::ConnectionCommon<C>) -> N {
    c.negotiated_key_exchange_group().unwrap().name()
}

/// A stock server with only X25519: a tls-net client without post-quantum
/// sent an X25519 share next to P-384, so no retry; with post-quantum, the
/// hybrid's X25519 half does the same.
#[cfg(not(feature = "fips"))]
#[test]
fn test_stock_server_with_only_x25519() {
    let mut pq = vec![false];
    if cfg!(feature = "aws-lc") {
        pq.push(true);
    }
    for post_quantum in pq {
        let mut ours = tls_net_client(post_quantum).connect("localhost").unwrap();
        let mut theirs = stock_server(&[N::X25519]);
        let kind = run(&mut ours, &mut theirs).unwrap();
        assert_eq!(group_of(&theirs), N::X25519, "post-quantum {post_quantum}");
        assert_eq!(
            kind,
            rustls::HandshakeKind::Full,
            "post-quantum {post_quantum}"
        );
    }
}

/// A stock server with P-384 first: rustls takes P-384 from a tls-net
/// client without post-quantum, which shared it, so no retry.
#[test]
fn test_stock_server_with_p384_first() {
    let mut ours = tls_net_client(false).connect("localhost").unwrap();
    let mut theirs = stock_server(&[N::secp384r1, N::X25519, N::secp256r1]);
    let kind = run(&mut ours, &mut theirs).unwrap();
    assert_eq!(group_of(&theirs), N::secp384r1);
    assert_eq!(kind, rustls::HandshakeKind::Full);
    let info = ours.info().unwrap();
    assert_eq!(info.group, Some(Group::Secp384r1));
    assert_eq!(info.kind, HandshakeKind::Full);
}

/// The one retry left: a tls-net client with post-quantum against a stock
/// server without it that lists P-384. rustls ranks P-384 over the
/// hybrid's X25519 half and asks for it (D-165 records why the client does
/// not send a third share).
#[cfg(feature = "aws-lc")]
#[test]
fn test_post_quantum_client_against_a_classic_stock_server() {
    let mut ours = tls_net_client(true).connect("localhost").unwrap();
    let mut theirs = stock_server(&[N::secp384r1, N::X25519, N::secp256r1]);
    let kind = run(&mut ours, &mut theirs).unwrap();
    assert_eq!(group_of(&theirs), N::secp384r1);
    assert_eq!(kind, rustls::HandshakeKind::FullWithHelloRetryRequest);
}

/// OpenSSL 3.0 to 3.4 by default: an X25519 share, P-256 and P-384 listed
/// after it (in a FIPS build, a P-256 share). No retry.
#[test]
fn test_openssl_like_client_needs_no_retry() {
    let (classic, groups): (N, &[N]) = if cfg!(feature = "fips") {
        (N::secp256r1, &[N::secp256r1, N::secp384r1])
    } else {
        (N::X25519, &[N::X25519, N::secp256r1, N::secp384r1])
    };
    let srv = tls_net_server();
    let mut ours = srv.accept().unwrap();
    let mut theirs = stock_client(groups, &FIRST);
    let kind = run(&mut ours, &mut theirs).unwrap();
    assert_eq!(kind, rustls::HandshakeKind::Full);
    assert_eq!(group_of(&theirs), classic);
}

/// Go 1.24 and later: the hybrid and X25519 shared. A server with the
/// hybrid takes it; one without takes X25519. No retry either way.
#[cfg(all(feature = "aws-lc", not(feature = "fips")))]
#[test]
fn test_go_like_client_needs_no_retry() {
    let groups = [N::X25519MLKEM768, N::X25519, N::secp256r1, N::secp384r1];
    let with = tls_net_server();
    let mut ours = with.accept().unwrap();
    let mut theirs = stock_client(&groups, &FIRST_TWO);
    assert_eq!(run(&mut ours, &mut theirs), Ok(rustls::HandshakeKind::Full));
    assert_eq!(group_of(&theirs), N::X25519MLKEM768);
    let without = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .policy(Policy::compatible().allow_post_quantum(false))
        .build()
        .unwrap();
    let mut ours = without.accept().unwrap();
    let mut theirs = stock_client(&groups, &FIRST_TWO);
    assert_eq!(run(&mut ours, &mut theirs), Ok(rustls::HandshakeKind::Full));
    assert_eq!(group_of(&theirs), N::X25519);
}
