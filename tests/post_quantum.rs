//! Post-quantum key exchange: hybrid X25519MLKEM768 through the aws-lc-rs
//! provider, preferred when both sides have it, a classic group otherwise,
//! against a stock rustls client and server; `Policy::allow_post_quantum`
//! turns it off. A ring build has classic groups only.

#![cfg(any(feature = "aws-lc", feature = "ring"))]

mod common;

use std::sync::Arc;

use common::data;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tls_net::{Event, Group, KeySource, Policy, TlsClient, TlsError, TlsServer};

const X25519MLKEM768: u16 = 0x11ec;

/// tls-net's first classic group: X25519, or P-256 in a FIPS build, where
/// X25519 is not approved and every preset leaves it out (D-095).
#[cfg(feature = "aws-lc")]
const CLASSIC: Group = if cfg!(feature = "fips") {
    Group::Secp256r1
} else {
    Group::X25519
};

fn server(policy: Policy) -> TlsServer {
    TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .policy(policy)
        .build()
        .unwrap()
}

#[cfg(feature = "aws-lc")]
fn client(policy: Policy) -> TlsClient {
    TlsClient::builder()
        .trust(tls_net::TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .policy(policy)
        .resumption(0)
        .build()
        .unwrap()
}

/// The build's stock rustls provider, with only `groups` when given.
fn stock_provider(classic_only: bool) -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "aws-lc")]
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(not(feature = "aws-lc"))]
    #[allow(deprecated, reason = "ring has no post-quantum groups; see D-160")]
    let mut p = rustls::crypto::ring::default_provider();
    if classic_only {
        p.kx_groups
            .retain(|g| u16::from(g.name()) != X25519MLKEM768);
    }
    p
}

fn stock_client(classic_only: bool) -> rustls::ClientConnection {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&data("ca.pem")) {
        roots.add(c.unwrap()).unwrap();
    }
    let config =
        rustls::ClientConfig::builder_with_provider(Arc::new(stock_provider(classic_only)))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    rustls::ClientConnection::new(Arc::new(config), name).unwrap()
}

#[cfg(feature = "aws-lc")]
fn stock_server() -> rustls::ServerConnection {
    let certs = CertificateDer::pem_slice_iter(&data("site.pem"))
        .map(Result::unwrap)
        .collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&data("site.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(stock_provider(false)))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    rustls::ServerConnection::new(Arc::new(config)).unwrap()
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
/// the handshake.
fn run<S: Step, C>(ours: &mut S, theirs: &mut rustls::ConnectionCommon<C>) -> Result<(), TlsError> {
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
            return Ok(());
        }
    }
    panic!("the handshake neither completed nor failed")
}

#[cfg(feature = "aws-lc")]
fn negotiated<C>(c: &rustls::ConnectionCommon<C>) -> u16 {
    u16::from(c.negotiated_key_exchange_group().unwrap().name())
}

#[cfg(feature = "aws-lc")]
mod aws_lc {
    use std::sync::Mutex;

    use tls_net::{HelloContext, HelloHook, HelloVerdict};

    use super::*;

    #[test]
    fn test_stock_rustls_client_gets_x25519mlkem768() {
        let srv = server(Policy::compatible());
        let mut ours = srv.accept().unwrap();
        let mut theirs = stock_client(false);
        run(&mut ours, &mut theirs).unwrap();
        assert_eq!(negotiated(&theirs), X25519MLKEM768);
        assert_eq!(ours.info().unwrap().group, Some(Group::X25519MlKem768));
        assert_eq!(srv.stats().post_quantum_handshakes, 1);
    }

    #[test]
    fn test_tls_net_client_gets_x25519mlkem768_from_a_stock_rustls_server() {
        let mut ours = client(Policy::client_default())
            .connect("localhost")
            .unwrap();
        let mut theirs = stock_server();
        run(&mut ours, &mut theirs).unwrap();
        assert_eq!(negotiated(&theirs), X25519MLKEM768);
        assert_eq!(ours.info().unwrap().group, Some(Group::X25519MlKem768));
    }

    #[test]
    fn test_classic_stock_client_falls_back_to_a_classic_group() {
        // The stock client shares its first classic group, P-384 in rustls
        // 0.23.49's order, and the server takes the share (D-165).
        let srv = server(Policy::compatible());
        let mut ours = srv.accept().unwrap();
        let mut theirs = stock_client(true);
        run(&mut ours, &mut theirs).unwrap();
        let info = ours.info().unwrap();
        assert_eq!(info.group, Some(Group::Secp384r1));
        assert_eq!(info.kind, tls_net::HandshakeKind::Full, "no retry needed");
        assert_eq!(srv.stats().post_quantum_handshakes, 0);
    }

    #[test]
    fn test_post_quantum_turned_off_on_the_client() {
        // The client offers no hybrid group at all: neither in its groups
        // nor as a key share, so the hello stays small.
        let seen = Arc::new(Groups::default());
        let srv = TlsServer::builder()
            .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
            .unwrap()
            .hello_hook(seen.clone())
            .build()
            .unwrap();
        let classic = client(Policy::client_default().allow_post_quantum(false));
        let mut s = srv.accept().unwrap();
        let mut c = classic.connect("localhost").unwrap();
        let (mut to_s, mut to_c, mut out) = (Vec::new(), Vec::new(), vec![0u8; 64 * 1024]);
        for _ in 0..8 {
            let (w, _) = c.step_once(&mut to_c, &mut out).unwrap();
            to_s.extend_from_slice(&out[..w]);
            let (w, _) = s.step_once(&mut to_s, &mut out).unwrap();
            to_c.extend_from_slice(&out[..w]);
        }
        // Without a post-quantum group the client shares its first classic
        // group and P-384 (D-164); a tls-net server takes the first in its
        // policy's order (D-165), no retry.
        let info = s.info().unwrap();
        assert_eq!(info.group, Some(CLASSIC));
        assert_eq!(info.kind, tls_net::HandshakeKind::Full);
        let (groups, shares) = seen.0.lock().unwrap().clone();
        assert!(
            !groups.is_empty() && !groups.contains(&X25519MLKEM768),
            "{groups:x?}"
        );
        assert!(!shares.contains(&X25519MLKEM768), "{shares:x?}");
        assert_eq!(
            shares,
            [CLASSIC.wire(), Group::Secp384r1.wire()],
            "{shares:x?}"
        );
        // A stock rustls server ranks P-384 first, and has its share.
        let mut ours = classic.connect("localhost").unwrap();
        let mut theirs = stock_server();
        run(&mut ours, &mut theirs).unwrap();
        let info = ours.info().unwrap();
        assert_eq!(info.group, Some(Group::Secp384r1));
        assert_eq!(info.kind, tls_net::HandshakeKind::Full);
    }

    #[test]
    fn test_post_quantum_turned_off_on_the_server() {
        // The stock client sends a hybrid share and a P-384 one (its first
        // classic group); a server with post-quantum off takes the P-384
        // share, no retry (D-165).
        let srv = server(Policy::compatible().allow_post_quantum(false));
        let mut ours = srv.accept().unwrap();
        let mut theirs = stock_client(false);
        run(&mut ours, &mut theirs).unwrap();
        let info = ours.info().unwrap();
        assert_eq!(info.group, Some(Group::Secp384r1));
        assert_eq!(info.kind, tls_net::HandshakeKind::Full);
        assert_eq!(srv.stats().post_quantum_handshakes, 0);
    }

    /// In a FIPS build both hybrids are approved: rustls follows SP 800-56C
    /// rev 2, where the first part of the shared secret decides, so
    /// X25519MLKEM768 (ML-KEM first) and secp256r1MLKEM768 (P-256 first)
    /// both count. The FIPS preset leads with secp256r1MLKEM768; the other
    /// presets keep X25519MLKEM768 and drop plain X25519.
    #[cfg(feature = "fips")]
    #[test]
    fn test_fips_build_negotiates_an_approved_hybrid() {
        let fips = Policy::fips();
        let srv = server(fips.clone());
        let mut s = srv.accept().unwrap();
        let mut c = client(fips).connect("localhost").unwrap();
        let (mut to_s, mut to_c, mut out) = (Vec::new(), Vec::new(), vec![0u8; 64 * 1024]);
        for _ in 0..8 {
            let (w, _) = c.step_once(&mut to_c, &mut out).unwrap();
            to_s.extend_from_slice(&out[..w]);
            let (w, _) = s.step_once(&mut to_s, &mut out).unwrap();
            to_c.extend_from_slice(&out[..w]);
        }
        assert_eq!(s.info().unwrap().group, Some(Group::Secp256r1MlKem768));
        assert!(srv.is_fips());
        let compatible = server(Policy::compatible());
        assert!(compatible.is_fips());
        let mut ours = compatible.accept().unwrap();
        let mut theirs = stock_client(false);
        run(&mut ours, &mut theirs).unwrap();
        assert_eq!(ours.info().unwrap().group, Some(Group::X25519MlKem768));
    }

    /// The groups and key shares of the last ClientHello.
    #[derive(Default)]
    struct Groups(Mutex<(Vec<u16>, Vec<u16>)>);

    impl HelloHook for Groups {
        fn on_client_hello(&self, ctx: &HelloContext<'_>) -> HelloVerdict {
            *self.0.lock().unwrap() = (
                ctx.view.groups().collect(),
                ctx.view.key_share_groups().collect(),
            );
            HelloVerdict::Continue
        }
    }
}

#[test]
fn test_required_but_not_allowed_is_refused() {
    let both = Policy::modern()
        .require_post_quantum(true)
        .allow_post_quantum(false);
    let e = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .policy(both.clone())
        .build()
        .unwrap_err();
    assert_eq!(
        e,
        TlsError::PolicyInvalid {
            reason: "post-quantum is required but not allowed"
        }
    );
    assert!(TlsClient::builder().policy(both).build().is_err());
    // `internal` requires post-quantum, so turning it off is refused too.
    assert!(
        TlsClient::builder()
            .policy(Policy::internal().allow_post_quantum(false))
            .build()
            .is_err()
    );
}

#[test]
fn test_summary_reports_the_switch() {
    let on = Policy::compatible().summary();
    assert!(on.post_quantum_allowed);
    let off = Policy::compatible().allow_post_quantum(false).summary();
    assert!(!off.post_quantum_allowed);
    assert!(off.groups.iter().all(|g| !g.is_post_quantum()));
    assert!(!off.groups.is_empty());
}

/// A ring build keeps classic groups: the default policy works and takes
/// the stock ring client's share, for its first group (P-384 in rustls
/// 0.23.49's ring order), with no retry.
#[cfg(all(feature = "ring", not(feature = "aws-lc")))]
#[test]
fn test_ring_build_negotiates_a_classic_group() {
    let srv = server(Policy::compatible());
    let mut ours = srv.accept().unwrap();
    let mut theirs = stock_client(false);
    run(&mut ours, &mut theirs).unwrap();
    let group = ours.info().unwrap().group.unwrap();
    assert!(!group.is_post_quantum());
    assert_eq!(group, Group::Secp384r1);
    assert_eq!(ours.info().unwrap().kind, tls_net::HandshakeKind::Full);
    assert_eq!(srv.stats().post_quantum_handshakes, 0);
}

/// Two tls-net ends in a ring build: the client shares X25519 and P-384
/// (D-164), the server takes X25519, first in its policy (D-165), so there
/// is no HelloRetryRequest.
#[cfg(not(feature = "aws-lc"))]
#[test]
fn test_ring_build_tls_net_to_tls_net_needs_no_retry() {
    let srv = server(Policy::compatible());
    let cl = TlsClient::builder()
        .trust(tls_net::TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .resumption(0)
        .build()
        .unwrap();
    let mut s = srv.accept().unwrap();
    let mut c = cl.connect("localhost").unwrap();
    let (mut to_s, mut to_c, mut out) = (Vec::new(), Vec::new(), vec![0u8; 64 * 1024]);
    for _ in 0..8 {
        let (w, _) = c.step_once(&mut to_c, &mut out).unwrap();
        to_s.extend_from_slice(&out[..w]);
        let (w, _) = s.step_once(&mut to_s, &mut out).unwrap();
        to_c.extend_from_slice(&out[..w]);
    }
    let info = s.info().unwrap();
    assert_eq!(info.group, Some(Group::X25519));
    assert_eq!(info.kind, tls_net::HandshakeKind::Full);
}
