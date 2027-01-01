//! The key exchange group a server takes (D-165).
//!
//! rustls 0.23.49 servers take the most secure group both sides list and
//! ask for a HelloRetryRequest when the client sent no key share for it, so
//! a client that shares X25519 and also lists P-384 (OpenSSL 3.0 to 3.4,
//! Go before 1.24, Java) pays a second round trip. tls-net has parsed the
//! ClientHello before rustls sees it, so it chooses the group itself and
//! hands rustls a copy of the host group's configuration that lists only
//! that group:
//!
//! 1. a post-quantum group both sides list: rustls's choice, with a retry
//!    when the client sent no share for it (post-quantum is never traded
//!    for a classic share);
//! 2. otherwise the first group in the policy's order that the client sent
//!    a well-formed share for;
//! 3. otherwise rustls's choice.
//!
//! Only when TLS 1.3 will be negotiated: in TLS 1.2 the same list governs
//! ECDHE, so such a hello keeps the full configuration. The copies differ
//! from the full configuration in their provider's group list only: they
//! share its verifier, certificate resolver, ticketer, session cache, and
//! key log. The rustls connection is created once, from the first hello,
//! and keeps its configuration through a retry.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

use crate::error::TlsError;
use crate::hello::ClientHelloView;

/// TLS 1.3 in `supported_versions`.
const TLS13: u16 = 0x0304;

/// One host group's copies, one for each classic group in its policy.
pub(crate) struct Choices {
    /// TLS 1.3 is in the host group's policy.
    tls13: bool,
    /// The policy's groups, in its order.
    groups: Vec<Choice>,
}

struct Choice {
    wire: u16,
    post_quantum: bool,
    /// The configuration with only this group; `None` for a post-quantum
    /// group, which is never narrowed to.
    only: Option<Arc<rustls::ServerConfig>>,
}

impl Choices {
    /// Builds the copies for `provider`'s groups with `only`, which makes
    /// the host group's configuration from a provider. With one group
    /// there is nothing to choose and no copy is made.
    pub(crate) fn new(
        provider: &CryptoProvider,
        tls13: bool,
        mut only: impl FnMut(Arc<CryptoProvider>) -> Result<rustls::ServerConfig, TlsError>,
    ) -> Result<Choices, TlsError> {
        let narrow = provider.kx_groups.len() > 1;
        let mut groups = Vec::with_capacity(provider.kx_groups.len());
        for &g in &provider.kx_groups {
            let post_quantum = g.name().post_quantum_secure();
            let only = if narrow && !post_quantum {
                let mut p = provider.clone();
                p.kx_groups = vec![g];
                Some(Arc::new(only(Arc::new(p))?))
            } else {
                None
            };
            groups.push(Choice {
                wire: u16::from(g.name()),
                post_quantum,
                only,
            });
        }
        Ok(Choices { tls13, groups })
    }

    /// The configuration for this hello: a copy with one group, or `full`.
    pub(crate) fn pick<'c>(
        &'c self,
        full: &'c Arc<rustls::ServerConfig>,
        view: &ClientHelloView<'_>,
    ) -> &'c Arc<rustls::ServerConfig> {
        self.choose(view)
            .and_then(|i| self.groups[i].only.as_ref())
            .unwrap_or(full)
    }

    /// The position of the group to narrow to, or `None` for rustls's
    /// own choice.
    fn choose(&self, view: &ClientHelloView<'_>) -> Option<usize> {
        let tls13 = self.tls13 && view.supported_versions().any(|v| v == TLS13);
        if !tls13 && !fault::on(Fault::Tls12) {
            return None;
        }
        let listed = |wire: u16| view.groups().any(|g| g == wire);
        if !fault::on(Fault::ClassicOverPostQuantum)
            && self.groups.iter().any(|c| c.post_quantum && listed(c.wire))
        {
            return None;
        }
        let shares = Shares::read(view)?;
        let usable = |c: &Choice| c.only.is_some() && listed(c.wire) && shares.usable(c.wire);
        if fault::on(Fault::RankOverOrder) {
            // rustls's ranking among the shared groups: P-384 first.
            return self
                .groups
                .iter()
                .position(|c| usable(c) && c.wire == 0x0018)
                .or_else(|| self.groups.iter().position(usable));
        }
        let found = self.groups.iter().position(usable);
        if found.is_none() && fault::on(Fault::NarrowWithoutShare) {
            return self
                .groups
                .iter()
                .position(|c| c.only.is_some() && listed(c.wire));
        }
        found
    }

    /// The copies, for the tests.
    #[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
    pub(crate) fn copies(&self) -> impl Iterator<Item = (u16, &Arc<rustls::ServerConfig>)> {
        self.groups
            .iter()
            .filter_map(|c| c.only.as_ref().map(|o| (c.wire, o)))
    }
}

/// The key shares of a hello, up to the parser's limit of 16.
struct Shares {
    entries: [(u16, usize, Option<u8>); 16],
    n: usize,
}

impl Shares {
    /// `None` when the list is longer than the parser allows or names a
    /// group twice: rustls then decides, with the full configuration.
    fn read(view: &ClientHelloView<'_>) -> Option<Shares> {
        let mut s = Shares {
            entries: [(0, 0, None); 16],
            n: 0,
        };
        for entry in view.key_share_shapes() {
            if s.n == s.entries.len() || s.entries[..s.n].iter().any(|e| e.0 == entry.0) {
                return None;
            }
            s.entries[s.n] = entry;
            s.n += 1;
        }
        Some(s)
    }

    /// A share for `wire` of the size its group needs: X25519 32 bytes,
    /// P-256 and P-384 an uncompressed point. A share of the wrong shape
    /// would fail with a copy where rustls could still have asked for
    /// another group, so it does not count.
    fn usable(&self, wire: u16) -> bool {
        self.entries[..self.n]
            .iter()
            .any(|&(group, len, first)| group == wire && shaped(group, len, first))
    }
}

fn shaped(group: u16, len: usize, first: Option<u8>) -> bool {
    match group {
        0x001d => len == 32,
        0x0017 => len == 65 && first == Some(4),
        0x0018 => len == 97 && first == Some(4),
        _ => false,
    }
}

/// A fault planted on purpose, to show the tests catch it.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// Rule 1 broken: a shared classic group is taken although both sides
    /// list a post-quantum one.
    ClassicOverPostQuantum,
    /// Rule 2 broken: the most secure shared group, not the policy's order.
    RankOverOrder,
    /// Rule 3 broken: without a usable share, the first classic group both
    /// list, which forces a retry for that group instead of rustls's.
    NarrowWithoutShare,
    /// Condition: the choice made for a hello that ends in TLS 1.2.
    Tls12,
    /// Condition: the configuration chosen again for the second hello after
    /// a retry.
    ChooseAgain,
    /// Condition: the copies built without the client-certificate rules.
    NoClientAuth,
}

#[cfg(test)]
pub(crate) mod fault {
    use std::cell::Cell;

    use super::Fault;

    thread_local! {
        static PLANTED: Cell<Option<Fault>> = const { Cell::new(None) };
    }

    pub(crate) fn on(f: Fault) -> bool {
        PLANTED.with(|p| p.get() == Some(f))
    }

    /// Plants `f` on this thread until the guard drops.
    #[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
    pub(crate) fn plant(f: Fault) -> Planted {
        PLANTED.with(|p| p.set(Some(f)));
        Planted
    }

    #[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
    pub(crate) struct Planted;

    #[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
    impl Drop for Planted {
        fn drop(&mut self) {
            PLANTED.with(|p| p.set(None));
        }
    }
}

/// Outside the tests no fault is ever planted.
#[cfg(not(test))]
mod fault {
    #[derive(Clone, Copy)]
    pub(super) enum Fault {
        ClassicOverPostQuantum,
        RankOverOrder,
        NarrowWithoutShare,
        Tls12,
    }

    pub(super) const fn on(_: Fault) -> bool {
        false
    }
}

#[cfg(not(test))]
use fault::Fault;

#[cfg(all(test, any(feature = "aws-lc", feature = "ring")))]
mod tests {
    use std::sync::Arc;

    use rustls::NamedGroup as N;
    use rustls::client::{KeyShareSelection, KeyShareSelector};
    use rustls::crypto::SupportedKxGroup;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    use super::{Fault, fault};
    use crate::session::{Event, MIN_OUTPUT_BUFFER, ServerSession};
    use crate::{
        ClientAuth, Group, HandshakeKind, KeySource, Policy, TlsError, TlsServer, TrustAnchors,
        Version,
    };

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// The build's first classic group: X25519, or P-256 in a FIPS build,
    /// where the server's policy leaves X25519 out (D-095).
    const CLASSIC: N = if cfg!(feature = "fips") {
        N::secp256r1
    } else {
        N::X25519
    };

    /// OpenSSL 3.0 to 3.4's default list, with the groups rustls has: the
    /// build's first classic group, then P-256 and P-384.
    const OPENSSL: &[N] = if cfg!(feature = "fips") {
        &[N::secp256r1, N::secp384r1]
    } else {
        &[N::X25519, N::secp256r1, N::secp384r1]
    };

    fn kx(name: N) -> &'static dyn SupportedKxGroup {
        *crate::provider::parts()
            .unwrap()
            .all_groups
            .iter()
            .find(|g| g.name() == name)
            .unwrap()
    }

    /// Sends key shares for the groups at these positions, whatever the
    /// server chose before.
    #[derive(Debug)]
    struct Share(&'static [usize]);

    impl KeyShareSelector for Share {
        fn select_key_shares(
            &self,
            _: Option<usize>,
            _: &[&'static dyn SupportedKxGroup],
        ) -> KeyShareSelection {
            self.0
                .iter()
                .fold(KeyShareSelection::new(), |s, &i| s.with(i))
        }
    }

    static FIRST: Share = Share(&[0]);
    static SECOND: Share = Share(&[1]);
    static FIRST_TWO: Share = Share(&[0, 1]);

    /// A stock rustls client listing `groups` in this order and sharing as
    /// `shares` says.
    struct Stock {
        groups: Vec<N>,
        shares: &'static Share,
        tls12: bool,
        client_cert: bool,
        resumption: Option<Arc<dyn rustls::client::ClientSessionStore>>,
    }

    impl Stock {
        fn new(groups: &[N], shares: &'static Share) -> Stock {
            Stock {
                groups: groups.to_vec(),
                shares,
                tls12: false,
                client_cert: false,
                resumption: None,
            }
        }

        fn connect(&self) -> rustls::ClientConnection {
            connect(Arc::new(self.config()))
        }

        fn config(&self) -> rustls::ClientConfig {
            let mut provider = crate::provider::parts().unwrap().base;
            provider.kx_groups = self.groups.iter().map(|&n| kx(n)).collect();
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(&data("ca.pem")) {
                roots.add(c.unwrap()).unwrap();
            }
            let versions: &[&rustls::SupportedProtocolVersion] = if self.tls12 {
                &[&rustls::version::TLS13, &rustls::version::TLS12]
            } else {
                &[&rustls::version::TLS13]
            };
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots);
            let mut config = if self.client_cert {
                let chain = CertificateDer::pem_slice_iter(&data("client.pem"))
                    .map(Result::unwrap)
                    .collect();
                let key = PrivateKeyDer::from_pem_slice(&data("client.key")).unwrap();
                builder.with_client_auth_cert(chain, key).unwrap()
            } else {
                builder.with_no_client_auth()
            };
            config.kx_selector = self.shares;
            if let Some(store) = &self.resumption {
                config.resumption = rustls::client::Resumption::store(Arc::clone(store));
            }
            config
        }
    }

    fn connect(config: Arc<rustls::ClientConfig>) -> rustls::ClientConnection {
        let name = ServerName::try_from("localhost").unwrap();
        rustls::ClientConnection::new(config, name).unwrap()
    }

    /// What the server saw at the end of a handshake.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        version: Version,
        group: Option<Group>,
        kind: HandshakeKind,
        peer_verified: bool,
    }

    /// Runs a tls-net server session against `client` to the end of the
    /// handshake.
    fn run(server: &TlsServer, mut client: rustls::ClientConnection) -> Result<Seen, String> {
        let mut s: ServerSession = server.accept().map_err(|e| e.to_string())?;
        let (mut to_s, mut out) = (Vec::new(), vec![0u8; 4 * MIN_OUTPUT_BUFFER]);
        let mut done = false;
        for _ in 0..16 {
            while client.wants_write() {
                client.write_tls(&mut to_s).unwrap();
            }
            let mut written = 0;
            loop {
                let p = s
                    .step(&mut to_s, &mut out[written..])
                    .map_err(|e: TlsError| format!("server: {e}"))?;
                let (consumed, w) = (p.consumed, p.written);
                done |= p.event == Event::HandshakeComplete;
                let idle = p.event == Event::NeedInput;
                to_s.drain(..consumed);
                written += w;
                if idle && consumed == 0 && w == 0 {
                    break;
                }
            }
            let mut rd = &out[..written];
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
            }
            client
                .process_new_packets()
                .map_err(|e| format!("client: {e}"))?;
            if done && !client.is_handshaking() && !client.wants_write() {
                let i = s.info().ok_or("no handshake information")?;
                return Ok(Seen {
                    version: i.version,
                    group: i.group,
                    kind: i.kind,
                    peer_verified: i.peer_verified,
                });
            }
        }
        Err("the handshake neither completed nor failed".into())
    }

    fn server(policy: Policy) -> TlsServer {
        TlsServer::builder()
            .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
            .unwrap()
            .policy(policy)
            .build()
            .unwrap()
    }

    fn group(n: N) -> Group {
        Group::from_wire(u16::from(n)).unwrap()
    }

    fn expect(seen: Result<Seen, String>, group_: N, kind: HandshakeKind) -> Result<(), String> {
        let seen = seen?;
        if seen.group == Some(group(group_)) && seen.kind == kind {
            Ok(())
        } else {
            Err(format!("{seen:?}, expected {group_:?} {kind:?}"))
        }
    }

    // The checks. Each returns what went wrong instead of panicking, so the
    // same check runs once as a test and once under a planted fault.

    /// OpenSSL 3.0 to 3.4 by default: a share for X25519, P-256 and P-384
    /// listed after it. The server takes the share, no retry.
    fn check_openssl_like() -> Result<(), String> {
        let client = Stock::new(OPENSSL, &FIRST);
        let srv = server(Policy::compatible());
        expect(run(&srv, client.connect()), CLASSIC, HandshakeKind::Full)
    }

    /// A client that shares the first classic group and P-384, as a tls-net
    /// client without post-quantum does: the policy's order wins, so the
    /// cheaper group (rule 2).
    fn check_policy_order() -> Result<(), String> {
        let client = Stock::new(&[CLASSIC, N::secp384r1], &FIRST_TWO);
        let srv = server(Policy::compatible());
        expect(run(&srv, client.connect()), CLASSIC, HandshakeKind::Full)
    }

    /// Lists the hybrid but shares only X25519: a retry for the hybrid, not
    /// the classic share (rule 1).
    #[cfg(all(feature = "aws-lc", not(feature = "fips")))]
    fn check_hybrid_listed_not_shared() -> Result<(), String> {
        let client = Stock::new(
            &[N::X25519MLKEM768, N::X25519, N::secp256r1, N::secp384r1],
            &SECOND,
        );
        let srv = server(Policy::compatible());
        expect(
            run(&srv, client.connect()),
            N::X25519MLKEM768,
            HandshakeKind::FullWithHelloRetry,
        )
    }

    /// No share for a group in the policy: rustls's choice, P-384 after a
    /// retry (rule 3).
    fn check_no_usable_share() -> Result<(), String> {
        let client = Stock::new(&[N::X25519, N::secp256r1, N::secp384r1], &FIRST);
        let p256_p384 = Policy::compatible()
            .groups(&[Group::Secp256r1, Group::Secp384r1])
            .map_err(|e| e.to_string())?;
        let srv = server(p256_p384);
        expect(
            run(&srv, client.connect()),
            N::secp384r1,
            HandshakeKind::FullWithHelloRetry,
        )
    }

    /// A hello that offers TLS 1.3 to a server that allows only TLS 1.2:
    /// the full list governs ECDHE, so rustls's P-384.
    fn check_tls12_keeps_the_full_list() -> Result<(), String> {
        let mut client = Stock::new(OPENSSL, &FIRST);
        client.tls12 = true;
        let tls12 = Policy::compatible()
            .versions(&[Version::Tls12])
            .map_err(|e| e.to_string())?;
        let seen = run(&server(tls12), client.connect())?;
        if seen.version == Version::Tls12 && seen.group == Some(Group::Secp384r1) {
            Ok(())
        } else {
            Err(format!("{seen:?}, expected TLS 1.2 with P-384"))
        }
    }

    /// After a retry the second hello meets the configuration the first
    /// one chose, and the handshake completes on the group asked for.
    fn check_retry_keeps_the_configuration() -> Result<(), String> {
        check_no_usable_share()
    }

    /// The copy still asks for the client certificate: a client with one
    /// is verified, a client without one is refused.
    fn check_copy_demands_client_certificate() -> Result<(), String> {
        let ca = TrustAnchors::from_pem(&data("ca.pem")).map_err(|e| e.to_string())?;
        let srv = TlsServer::builder()
            .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
            .unwrap()
            .client_auth(ClientAuth::required(ca))
            .build()
            .map_err(|e| e.to_string())?;
        let mut with = Stock::new(OPENSSL, &FIRST);
        with.client_cert = true;
        let seen = run(&srv, with.connect())?;
        if seen.group != Some(group(CLASSIC)) || seen.kind != HandshakeKind::Full {
            return Err(format!("{seen:?}: the copy was not used"));
        }
        if !seen.peer_verified {
            return Err("the client certificate was not verified".into());
        }
        let without = Stock::new(OPENSSL, &FIRST);
        match run(&srv, without.connect()) {
            Err(e) if e.starts_with("server: ") || e.starts_with("client: ") => Ok(()),
            other => Err(format!("a client without a certificate: {other:?}")),
        }
    }

    fn check_all() -> Vec<(&'static str, Result<(), String>)> {
        vec![
            ("openssl-like", check_openssl_like()),
            ("policy order", check_policy_order()),
            ("no usable share", check_no_usable_share()),
            ("TLS 1.2", check_tls12_keeps_the_full_list()),
            ("retry", check_retry_keeps_the_configuration()),
            (
                "client certificate",
                check_copy_demands_client_certificate(),
            ),
        ]
    }

    #[test]
    fn test_every_check_passes() {
        for (name, r) in check_all() {
            assert_eq!(r, Ok(()), "{name}");
        }
        #[cfg(all(feature = "aws-lc", not(feature = "fips")))]
        assert_eq!(check_hybrid_listed_not_shared(), Ok(()));
    }

    #[cfg(all(feature = "aws-lc", not(feature = "fips")))]
    #[test]
    fn test_planted_classic_over_post_quantum_is_caught() {
        let _f = fault::plant(Fault::ClassicOverPostQuantum);
        let r = check_hybrid_listed_not_shared();
        assert!(
            r.as_ref().is_err_and(|e| e.contains("kind: Full,")),
            "{r:?}"
        );
    }

    #[test]
    fn test_planted_rank_over_order_is_caught() {
        let _f = fault::plant(Fault::RankOverOrder);
        let r = check_policy_order();
        assert!(r.as_ref().is_err_and(|e| e.contains("Secp384r1")), "{r:?}");
    }

    #[test]
    fn test_planted_narrow_without_share_is_caught() {
        let _f = fault::plant(Fault::NarrowWithoutShare);
        let r = check_no_usable_share();
        assert!(r.as_ref().is_err_and(|e| e.contains("Secp256r1")), "{r:?}");
    }

    #[test]
    fn test_planted_tls12_choice_is_caught() {
        let _f = fault::plant(Fault::Tls12);
        let r = check_tls12_keeps_the_full_list();
        assert!(r.as_ref().is_err_and(|e| e.contains("Tls12")), "{r:?}");
    }

    #[test]
    fn test_planted_choose_again_is_caught() {
        let _f = fault::plant(Fault::ChooseAgain);
        let r = check_retry_keeps_the_configuration();
        assert!(
            r.as_ref()
                .is_err_and(|e| e.starts_with("server: ") || e.starts_with("client: ")),
            "{r:?}"
        );
    }

    #[test]
    fn test_planted_no_client_auth_is_caught() {
        let _f = fault::plant(Fault::NoClientAuth);
        let r = check_copy_demands_client_certificate();
        assert!(r.is_err(), "{r:?}");
    }

    /// Resumption across two groups: the first connection on one copy, the
    /// second on another, through the shared ticketer. One client
    /// configuration with a different key share each time, since rustls
    /// offers a stored session only to the configuration's own verifier.
    #[test]
    fn test_resumption_across_two_groups() {
        let srv = server(Policy::compatible());
        let mut stock = Stock::new(&[CLASSIC, N::secp384r1], &FIRST);
        stock.resumption = Some(Arc::new(rustls::client::ClientSessionMemoryCache::new(8)));
        let first = stock.config();
        let mut second = first.clone();
        second.kx_selector = &SECOND;
        let a = run(&srv, connect(Arc::new(first))).unwrap();
        assert_eq!(
            (a.group, a.kind),
            (Some(group(CLASSIC)), HandshakeKind::Full)
        );
        let b = run(&srv, connect(Arc::new(second))).unwrap();
        assert_eq!(
            (b.group, b.kind),
            (Some(Group::Secp384r1), HandshakeKind::Resumed)
        );
    }

    /// Every copy shares the full configuration's state and settings and
    /// lists exactly one group of the policy.
    #[test]
    fn test_copies_share_everything_but_the_group() {
        let srv = server(Policy::compatible());
        let state = srv.state_for_tests();
        let (full, choices) = (&state.configs[0], &state.choices[0]);
        let policy_groups: Vec<u16> = full
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        let mut n = 0;
        for (wire, copy) in choices.copies() {
            n += 1;
            let groups: Vec<u16> = copy
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| u16::from(g.name()))
                .collect();
            assert_eq!(groups, [wire]);
            assert!(policy_groups.contains(&wire));
            assert!(Arc::ptr_eq(&copy.session_storage, &full.session_storage));
            assert!(Arc::ptr_eq(&copy.ticketer, &full.ticketer));
            assert!(Arc::ptr_eq(&copy.key_log, &full.key_log));
            assert!(Arc::ptr_eq(&copy.cert_resolver, &full.cert_resolver));
            assert_eq!(copy.alpn_protocols, full.alpn_protocols);
            assert_eq!(copy.send_tls13_tickets, full.send_tls13_tickets);
            assert_eq!(copy.ignore_client_order, full.ignore_client_order);
            assert_eq!(copy.max_fragment_size, full.max_fragment_size);
            assert_eq!(copy.require_ems, full.require_ems);
            assert_eq!(copy.fips(), full.fips());
            assert_eq!(
                copy.crypto_provider().cipher_suites.len(),
                full.crypto_provider().cipher_suites.len()
            );
        }
        let classic = policy_groups
            .iter()
            .filter(|&&w| !N::from(w).post_quantum_secure())
            .count();
        assert_eq!(n, classic);
    }

    /// One group in the policy: nothing to choose, no copy.
    #[test]
    fn test_one_group_makes_no_copy() {
        let srv = server(Policy::compatible().groups(&[Group::Secp384r1]).unwrap());
        assert_eq!(srv.state_for_tests().choices[0].copies().count(), 0);
    }

    /// A share of the wrong size is not taken: rustls decides.
    #[test]
    fn test_share_shapes() {
        use super::shaped;
        assert!(shaped(0x001d, 32, Some(9)));
        assert!(!shaped(0x001d, 31, Some(9)));
        assert!(shaped(0x0017, 65, Some(4)));
        assert!(!shaped(0x0017, 65, Some(2)));
        assert!(shaped(0x0018, 97, Some(4)));
        assert!(!shaped(0x0018, 0, None));
        assert!(!shaped(0x11ec, 1216, Some(1)));
    }
}
