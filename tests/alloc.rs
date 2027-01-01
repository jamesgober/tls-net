//! NFR-1: tls-net's own code allocates nothing on the established record path.
//!
//! rustls 0.23 allocates one `Vec` per record in each direction (D-035):
//! `encrypt` builds each record in a `Vec` before copying it out, and a
//! received record is copied into an owned `Vec`. The test counts every
//! allocation on this thread while records flow, and checks that the total
//! is exactly rustls's one per record each way, so tls-net adds none.

#![cfg(any(feature = "aws-lc", feature = "ring"))]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Write as _;

use common::{End, data, pump};
use tls_net::{Event, KeySource, TlsClient, TlsServer, TrustAnchors};

struct Counting;

thread_local! {
    static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|c| {
            if let Some(n) = c.get() {
                c.set(Some(n + 1));
            }
        });
        // SAFETY: forwarding the caller's layout to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System.alloc` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn counting<R>(f: impl FnOnce() -> R) -> (R, usize) {
    COUNT.with(|c| c.set(Some(0)));
    let r = f();
    let n = COUNT.with(|c| c.replace(None)).unwrap_or(0);
    (r, n)
}

#[test]
fn test_established_path_allocates_only_rustls_record_buffers() {
    let server = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .build()
        .unwrap();
    let client = TlsClient::builder()
        .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .build()
        .unwrap();
    let (mut srv, mut cli) = (
        server.accept().unwrap(),
        client.connect("localhost").unwrap(),
    );
    let (mut s, mut c) = (End::new(usize::MAX), End::new(usize::MAX));
    pump(&mut srv, &mut s, &mut cli, &mut c);
    assert!(s.complete && c.complete);

    const RECORDS: usize = 100;
    let payload = vec![0x42u8; 16_384];
    let mut wire = vec![0u8; RECORDS * (16_384 + 64)];
    let mut out = vec![0u8; 64 * 1024];

    // Warm up: rustls's plaintext queue allocates its buffer on first use.
    let n = cli.encrypt(&payload, &mut wire).unwrap();
    let p = srv.step(&mut wire[..n], &mut out).unwrap();
    assert!(matches!(p.event, Event::Data(d) if d.len() == payload.len()));

    // Client side: encrypt RECORDS full records.
    let (len, encrypt_allocs) = counting(|| {
        let mut len = 0;
        for _ in 0..RECORDS {
            len += cli.encrypt(&payload, &mut wire[len..]).unwrap();
        }
        len
    });

    // Server side: decrypt them, one `Data` per step.
    let (got, step_allocs) = counting(|| {
        let mut input = &mut wire[..len];
        let mut got = 0;
        loop {
            let p = srv.step(input, &mut out).unwrap();
            let consumed = p.consumed;
            match p.event {
                Event::Data(d) => got += d.len(),
                Event::NeedInput => break,
                other => panic!("{other:?}"),
            }
            input = &mut input[consumed..];
        }
        got
    });

    assert_eq!(got, RECORDS * payload.len());
    assert_eq!(
        encrypt_allocs, RECORDS,
        "encrypt: rustls builds one Vec per record; tls-net adds none"
    );
    assert_eq!(
        step_allocs, RECORDS,
        "step: rustls copies one Vec per record; tls-net adds none"
    );
}

#[test]
fn test_accept_and_hello_parse_do_not_allocate_in_tls_net() {
    let server = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .build()
        .unwrap();
    // accept: one Arc clone per slot, no allocation. Warm up first: on macOS
    // the standard library allocates a mutex's pthread object on first lock.
    drop(server.accept().unwrap());
    let (session, n) = counting(|| server.accept().unwrap());
    assert_eq!(n, 0);
    drop(session);
    let client = TlsClient::builder()
        .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .build()
        .unwrap();
    let mut cli = client.connect("localhost").unwrap();
    let mut out = vec![0u8; 64 * 1024];
    let p = cli.step(&mut [], &mut out).unwrap();
    let hello = out[..p.written].to_vec();
    let limits = tls_net::HelloLimits::new();
    let (parsed, n) = counting(|| {
        let r = tls_net::parse_client_hello(&hello, &limits).unwrap();
        matches!(r, tls_net::HelloParse::Complete { .. })
    });
    assert!(parsed);
    assert_eq!(n, 0, "the ClientHello parser allocates nothing");
    let (name, n) = counting(|| tls_net::normalize_server_name("WWW.Example.COM."));
    assert!(name.is_some());
    assert_eq!(n, 0, "SNI normalisation allocates nothing");
}

#[test]
fn test_t27_half_open_session_allocates_nothing() {
    // A connection that sent one byte of its ClientHello holds its session
    // and nothing on the heap: 10,000 such connections cost 10,000 times the
    // session's inline size, flat (T-27).
    let server = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .build()
        .unwrap();
    drop(server.accept().unwrap());
    let mut out = vec![0u8; 64 * 1024];
    let ((), n) = counting(|| {
        for _ in 0..1_000 {
            let mut s = server.accept().unwrap();
            let mut first = [22u8];
            let p = s.step(&mut first, &mut out).unwrap();
            assert!(matches!(p.event, tls_net::Event::NeedInput));
            drop(s);
        }
    });
    assert_eq!(n, 0, "accept plus a one-byte step allocated");
    assert!(std::mem::size_of::<tls_net::ServerSession>() < 2048);
}

/// The build's TLS 1.3 suite with the longest hash, which costs the provider
/// most: with a 48-byte hash the first step's HKDF label is 82 bytes.
fn sha384_suite() -> &'static rustls::Tls13CipherSuite {
    #[cfg(feature = "aws-lc")]
    let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384;
    #[cfg(not(feature = "aws-lc"))]
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384;
    match suite {
        rustls::SupportedCipherSuite::Tls13(suite) => suite,
        rustls::SupportedCipherSuite::Tls12(_) => unreachable!(),
    }
}

/// What rustls and its provider allocate for the two HKDF steps of the
/// exporter (RFC 8446 section 7.5), counted on their own.
fn exporter_steps_allocations() -> usize {
    use rustls::crypto::tls13::OkmBlock;
    let suite = sha384_suite();
    let steps = || {
        let empty = suite.common.hash_provider.hash(&[]);
        let secret = OkmBlock::new(&[7u8; 48]);
        let expander = suite.hkdf_provider.expander_for_okm(&secret);
        let inner = expander.expand_block(&[
            &48u16.to_be_bytes(),
            &[30],
            b"tls13 ",
            b"EXPORTER-Channel-Binding",
            &[48],
            empty.as_ref(),
        ]);
        let expander = suite.hkdf_provider.expander_for_okm(&inner);
        let mut out = [0u8; 32];
        expander
            .expand_slice(
                &[
                    &32u16.to_be_bytes(),
                    &[14],
                    b"tls13 ",
                    b"exporter",
                    &[48],
                    empty.as_ref(),
                ],
                &mut out,
            )
            .unwrap();
        out
    };
    steps(); // anything made once per process
    counting(steps).1
}

/// Channel binding's heap cost per handshake (D-163), exactly: on each side
/// tls-net's own two allocations (the configuration copy and the capture),
/// with ALPN the copied protocol list (one, and one per protocol), plus what
/// the provider allocates for the two exporter steps, and nothing else.
///
/// rustls writes the ClientHello's extensions in a random order, so its
/// buffer grows once more in some handshakes than in others. The least of
/// many handshakes is the same every time, so that is what is compared. The
/// provider's share is counted here rather than written down, because it is
/// not tls-net's to fix. Measured with aws-lc-rs 1.20.0, FIPS build
/// included: 5 per side (two boxed expanders, their two keys, and the
/// 82-byte label). Measured with ring 0.17.14: 2. Read from source, not
/// measured: 3 with aws-lc-rs 1.19.0, which kept the keys on the stack.
#[test]
fn test_channel_binding_allocations_per_handshake() {
    const HANDSHAKES: usize = 64;
    // Apple's standard library allocates a mutex on its first lock; the
    // capture has one.
    const OWN: usize = if cfg!(target_vendor = "apple") { 3 } else { 2 };

    let least = |on: bool, alpn: &[tls_net::Alpn]| {
        let policy = tls_net::Policy::modern()
            .cipher_suites(&[tls_net::CipherSuite::Tls13Aes256GcmSha384])
            .unwrap();
        let server = TlsServer::builder()
            .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
            .unwrap()
            .policy(policy)
            .alpn(alpn)
            .channel_binding(on)
            .session_cache(0)
            .tickets(tls_net::TicketMode::Off, 0)
            .build()
            .unwrap();
        let client = TlsClient::builder()
            .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
            .alpn(alpn)
            .channel_binding(on)
            .resumption(0)
            .build()
            .unwrap();
        // Both sessions' whole lives, counted.
        (0..HANDSHAKES)
            .map(|_| {
                counting(|| {
                    let mut s = server.accept().unwrap();
                    let mut c = client.connect("localhost").unwrap();
                    let (mut se, mut ce) = (End::new(usize::MAX), End::new(usize::MAX));
                    pump(&mut s, &mut se, &mut c, &mut ce);
                    assert!(s.info().is_some() && c.info().is_some());
                    if on {
                        assert_eq!(s.channel_binding().unwrap(), c.channel_binding().unwrap());
                    }
                })
                .1
            })
            .min()
            .unwrap()
    };
    let provider = exporter_steps_allocations();
    let two = [tls_net::Alpn::H2, tls_net::Alpn::HTTP_1_1];
    for (alpn, list) in [(&two[..0], 0), (&two[..], 3)] {
        let (off, on) = (least(false, alpn), least(true, alpn));
        let (n, own) = (alpn.len(), OWN + list);
        // Past the test harness's capture, so a passing run shows the numbers.
        let _ = writeln!(
            std::io::stderr(),
            "channel binding, allocations per handshake, {n} ALPN protocols: \
             off {off}, on {on}; per side {own} tls-net's and {provider} the provider's"
        );
        assert_eq!(
            on,
            off + 2 * (own + provider),
            "{n} ALPN protocols: off {off}, on {on}, provider {provider} per side"
        );
    }
}
