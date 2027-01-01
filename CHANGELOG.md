<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>tls-net</code> will be documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html/">Semantic Versioning</a>.
</p>

---

## [Unreleased]

---

## [0.14.0] - 2027-01-01

Channel binding.

### Added

- **RFC 9266 `tls-exporter` channel binding** on TCP and QUIC sessions:
  `channel_binding(true)` on `ServerBuilder` and `ClientBuilder`, and
  `channel_binding()` on `ServerSession`, `ClientSession`, `TlsStream`, and
  `QuicSession`. It gives 32 bytes that are the same on both ends of one
  connection and different on every other, so an authentication exchange
  inside the connection that signs or MACs them is bound to it. Off by
  default, TLS 1.3 only; otherwise `ChannelBindingUnavailable`
  (`TLS-0049`), whose `BindingUnavailable` says which: `Off` or `Tls12`.
  `docs/API.md` says how to use the value, with an example. Over TCP, where
  rustls 0.23 has no exporter, each connection gets a copy of its
  configuration that receives the exporter master secret alone; tls-net's
  copy of the secret is wiped when the handshake completes or fails, or the
  session is dropped, and rustls keeps its own as it always does (D-163).
- A daily CI job (`audit.yml`, also started by hand) runs `cargo audit` and
  `cargo deny check advisories` on a freshly generated lock file.

---

## [0.13.1] - 2026-12-31

Key exchange after rustls 0.23.49.

### Fixed

- **A second round trip for many clients.** rustls 0.23.49, a patch release
  that `cargo update` pulls in, changed how a server picks the key exchange
  group: it takes the most secure group both sides list (post-quantum
  hybrids, then P-384, then X25519 and P-256) and asks the client to retry
  when it sent no key share for that group. Clients that share X25519 and
  also list P-384 got a HelloRetryRequest from every tls-net server: OpenSSL
  3.0 to 3.4 with default settings (curl, Python, .NET on Linux), Go before
  1.24, Java, and Go 1.24 against a server without post-quantum. That is one
  more round trip per handshake (two more QUIC Initial packets), P-384 work
  instead of X25519 on the server, and `Policy::groups`' order no longer
  honoured. No handshake failed because of it, except in one edge: the
  second ClientHello counts against `HandshakeLimits::max_handshake_bytes`,
  so a budget set within about 0.5 KiB of what a client already sends could
  refuse it. A tls-net server now chooses the group itself for a TLS 1.3
  hello and hands rustls a configuration that lists only that group:
  1. a post-quantum group both sides list: rustls's choice (with a retry if
     the client did not share it, so post-quantum is never traded for a
     classic share);
  2. otherwise the first group in the policy's order that the client sent
     a share for;
  3. otherwise rustls's choice.

  A TLS 1.2 handshake, and a hello tls-net cannot fully read, keep the full
  list. QUIC takes the same path.

  **Workaround without upgrading:** drop P-384 from the server's policy
  (`Policy::compatible().groups(&[Group::X25519MlKem768, Group::X25519,
  Group::Secp256r1])`, without the hybrid in a ring build and without
  X25519 in a FIPS build), or pin `rustls = "=0.23.48"`.

### Changed

- rustls 0.23.49 is the minimum.
- A tls-net client without post-quantum (turned off, or a ring build) sends
  key shares for its first classic group and P-384, so neither a rustls
  0.23.49 server (which takes P-384) nor a server that takes any offered
  share (which takes the cheaper group) asks for a retry. With
  post-quantum, the client sends the hybrid and its X25519 half, as before.
- `Policy::groups` and `HandshakeLimits::max_handshake_bytes` document the
  above.

---

## [0.13.0] - 2026-12-04

A switch for post-quantum key exchange, and tests against stock rustls.

### Added

- `Policy::allow_post_quantum(on)`: on by default. Off drops the hybrid
  X25519MLKEM768 group, for a peer that mishandles the larger ClientHello.
  Requiring post-quantum with it off is refused when the policy is built.
- `PolicySummary::post_quantum_allowed`.
- `tests/post_quantum.rs`: tls-net against a stock rustls client and server
  both ways, the classic fallback, the switch on either side, and a ring
  build.

### Notes

- Nothing changes by default: with aws-lc, X25519MLKEM768 is offered first
  and a peer without it falls back to a classic group, as since 0.2.
- Turning it off on a server costs a HelloRetryRequest with clients that
  lead with only a hybrid key share, as stock rustls does.

---

## [0.12.0] - 2026-12-04

Pre-1.0 checks. No API change.

### Added

- `tests/EDGE-CASES.md`: the edge-case list, 80 groups from the ClientHello
  parser to QUIC, each with the tests that cover it.
- Tests for what writing it turned up untested: the ClientHello body checks
  (a session ID over 32 bytes, an empty or odd cipher list, compression
  without null, a wrong extensions length, bad ALPN lists), a
  HelloRetryRequest handshake with ALPN checked on the second hello, and an
  unknown name served the default certificate, and the peer identity built
  only when read. All passed as written; no code needed changing.
- `docs/ARCHITECTURE.md`: how tls-net is built and how a connection moves
  through it.

### Security

- Dependency audit and `cargo deny` re-run: nothing reported. The runtime
  dependency tree is unchanged since 0.10.

---

## [0.11.1] - 2026-12-04

Works with net-io 0.8, and with rustls 0.23.48.

### Changed

- net-io may be `>= 0.7, < 0.9`, so an application can pair tls-net with
  serve-net 0.11 on net-io 0.8. The seam did not change.
- rustls 0.23.48 or newer.
- `accept_quic` and `connect_quic` refuse a policy without
  `TLS_AES_128_GCM_SHA256`: QUIC's Initial packets use it whatever suite the
  handshake picks, and rustls 0.23.48 would refuse the connection later.

### Added

- `QuicSession::read_handshake_in(space, data)`, with `quic::Space` and
  `KeyChange::space()`. It checks that a handshake message does not span
  packet number spaces, and a server takes the ClientHello only in Initial
  packets. Both fail the session with `unexpected_message`.

### Deprecated

- `QuicSession::read_handshake`: it cannot make that check. Use
  `read_handshake_in`.

---

## [0.11.0] - 2026-11-20

QUIC. tls-net now runs the TLS handshake for a QUIC transport and hands out
its packet keys, behind the new `quic` feature. Nothing changes without it.

### Added

- `TlsServer::accept_quic` and `TlsClient::connect_quic` (and
  `WorkerAcceptor::accept_quic`, `TlsClient::connect_quic_to`) return a
  `QuicSession`: feed it CRYPTO data with `read_handshake`, take what to send
  with `write_handshake`, and install the keys each `KeyChange` hands out.
- A QUIC ClientHello goes through the same checks as one over TCP: the
  parser and its budgets, the hello hook, the SNI table and host groups, the
  handshake budget, the capacity cap, and the checks at completion.
- `PacketKey` (`seal`, `open`, the AEAD limits), `HeaderKey::mask`, and
  `Secrets::next_packet_keys` for key updates.
- `quic::initial_keys` and `quic::retry_tag`, which need no session.
- `ClientHelloView::is_quic`; JA4 starts with `q` for a hello over QUIC.
- `TlsError::QuicInput` (`TLS-0048`).
- Fuzz targets `quic_hello_parse`, `quic_step_server`, `quic_step_client`.

### Notes

- QUIC needs TLS 1.3 and an ALPN protocol; `accept_quic` and `connect_quic`
  refuse a configuration without them. A policy that also allows TLS 1.2
  still works: QUIC connections only ever use TLS 1.3.
- QUIC version 1 only. 0-RTT and QUIC version 2 come later.

---

## [0.10.0] - 2026-11-11

A simpler API, a few renames, and security fixes. I went through the
API against how it is used and fixed what was harder than it needed to
be, breaking changes included. Migration: `docs/MIGRATION-0.10.md`.

### Security

- Host policies: a client that sent no SNI, or another name the same
  certificate covers, got the default group's rules (for example no client
  certificate) and could then send a request for the protected host.
  `TlsServer::host_scope(server_name)` gives each connection a `HostScope`,
  and `HostScope::permits(host)` tells the HTTP layer whether a request's
  `Host` belongs to the connection's host group; answer `421` when it does
  not. `HostPolicy` documents the check as required.
- An established session no longer keeps the configuration it was accepted
  under, private keys included, alive after a reload.
- A client's CRLs need trust anchors, and a client with CRLs refuses a
  pinned identity without `require_chain`; before, the CRLs could be
  accepted and never applied.
- Tickets carry their issue time and open for one period, their advertised
  lifetime, instead of up to two. Tickets issued by 0.9 are refused
  once after the upgrade: those clients do one full handshake.
- `LoadLimits` and `HandshakeLimits` fields set directly are clamped to the
  setters' ranges.
- With feature `net-io`, an ALPN name longer than 32 bytes is refused at
  `build`; net-io would have reported it as no ALPN.

### Added

- `TlsStream`: a client or server over any blocking `Read + Write`, in one
  call: `client.connect_stream("example.com", tcp)?` and
  `server.accept_stream(tcp)?`. `TlsStream::client` and `TlsStream::server`
  take a session made another way (STARTTLS, a pinned identity). `read`
  returns `Ok(0)` only after `close_notify`; an EOF without it is an
  `UnexpectedEof` error carrying `UncleanClose`.
- `TlsError::Transport { kind }` (`TLS-0047`): the transport under a
  `TlsStream` failed.
- `HostScope` and `TlsServer::host_scope`.
- `HandshakeInfo::peer_verified`: whether the peer's certificate was
  verified. `peer` can be `None` when a verified certificate cannot be read,
  so authorise on `peer`, not on this alone.
- A fuzz target for `Host` values, `host_value`.

### Changed

- `ServerReader` and `TlsServer::reader()` are `WorkerAcceptor` and
  `TlsServer::worker_acceptor()`.
- `HelloParser::parse` is the function `parse_client_hello`.
- `INCOMING_MIN` and `OUTGOING_MIN` are `MIN_INPUT_BUFFER` and
  `MIN_OUTPUT_BUFFER` (same values).
- `ServerStats::snapshot_version` is `config_version`.
- `docs/API.md` follows the house format, and every example in it and in the
  README is compiled as a doctest.
- `HandshakeLimits::max_in_progress` returns `Self`; it could not fail.
- Expiry thresholds never put a certificate in `Warn` or `Critical` when it
  is issued: a certificate under 2 days was `Critical` for its whole life.
- Builder settings may come in any order: a certificate added before
  `load_limits`, `validity_skew`, or `allow_group_readable_key` changed is
  loaded again at `build`, so startup and reload check the same files the
  same way.
- `Policy::versions` on a preset follows with the preset's suites, so
  `Policy::modern().versions(&[Tls13, Tls12])` builds.
- The peer identity is built on the first `info()` call; the
  completion counters had built it on every handshake.

### Removed

- `TlsServer::handshakes_in_progress`, `sni_disagreements`, and `version`:
  read `stats().in_progress`, `stats().sni_disagreements`, and
  `stats().config_version`.
- `ServerBuilder::new`, `ClientBuilder::new`, and their `Default` impls:
  `TlsServer::builder()` and `TlsClient::builder()` are the way in.

### Documentation

- `docs/OPERATIONS.md`: a root certificate in the chain file is sent, not
  ignored; the expiry thresholds; the ticket lifetime.
- `docs/API.md`: `Event::EarlyData` does not exist and is gone from the
  listing; the `HostPolicy` example now shows the `Host` check.

---

## [0.9.1] - 2026-11-09

Polish. A fix to match the documentation, a missing fuzz target, and the 1.0
readiness note. No API change.

### Fixed

- `ServerSession::alert`, `ClientSession::alert`, and `TlsEvent::HandshakeFailed`
  now report the alert rustls sent for a refused certificate (for example
  `certificate_unknown` for a client key that matches no pin) and for a
  missing client certificate the server requires (`certificate_required`).
  They reported `None`. Other alerts rustls sends are still `None`, as the
  docs now say (D-139).

### Tests

- The back-channel tests print the server's events, the socket error behind
  `UncleanClose`, and the peer's alert when it arrived before a reset, so the
  one unexplained CI failure of 0.9.0 can be traced if it recurs.
- A seventh fuzz target, `import_sealed`: arbitrary bytes as a ticket-key
  hand-off never import, and sealed as an export's plaintext only the two
  layouts an export writes import (D-140).

### Documentation

- `docs/STABILITY-1.0.md`: the 1.0 readiness note, a draft that lists every
  gate item as met or open, with the evidence and the decisions left.

---

## [0.9.0] - 2026-11-08

Beta. The API is frozen: later changes are additive or fix a finding.

### Security

- A peer could make `encrypt` or `close` panic by sending a valid record
  holding part of a post-handshake message (a ticket or key update split over
  records). Both now return `WrongState` until `step` has the rest (D-126,
  T-29).
- Resumption is bound to each host group's client-authentication rules
  (mode, anchors, pins, CRLs): a session made under looser rules no longer
  resumes after a publish tightens them, and a resumed session whose client
  certificate has expired is refused (D-125, T-30).
- With `refuse_malformed(false)`, a hello tls-net cannot read goes to rustls
  only when there is one host group, no hook, and no required ALPN; a
  required ALPN is checked again at completion, which also covers a second
  hello after a HelloRetryRequest (D-127).
- `import_sealed` refuses an export from another ticket period or more than
  one epoch ahead, which could freeze key rotation (D-130).
- `HelloLimits` fields are held to their ranges inside the parser (D-128).

### Changed

- `Ja4::from_str` is now `Ja4::parse` (D-138).
- `Policy::internal()` needs `ClientAuth::required` or `pinned`, and CRLs need
  anchors, at `build` (D-131).
- `publish` applies `max_in_progress`; `sni_disagreements` counts for the
  server's lifetime; the 96 KiB client-auth budget applies whenever
  `max_handshake_bytes` is at its default (D-132).
- `close` asks for 64 bytes of output before it writes; `encrypt` and `close`
  wait while records from `step` are queued; in `Hello` the session asks for
  the input the hello parser needs (D-129).
- Ticket exports carry the period (format version 2); exports from 0.8 are
  refused, and tickets from 0.8 do not open, so the upgrade costs each client
  one full handshake.
- `reload_from_*` keeps the names of a `certificate_for` certificate (D-136).
- OCSP staples go to the certificate their `certID` names (D-137).

### Fixed

- Pinned client identities resume, and work with `TrustAnchors::platform()`
  (D-133).
- A verified client certificate with one unreadable name keeps its identity
  (D-134).
- A key read from a path without a length (a FIFO, procfs) is read into a
  buffer that never grows (D-135).

### Added

- `ClientHelloView::server_name_raw`: the SNI bytes as sent (D-138).
- `docs/SECURITY.md`: the 0.9 adversarial review.

---

## [0.8.0] - 2026-11-08

Alpha. No API change.

### Added

- The net-io seam sets `TlsInfo::peer_spki_sha256` to the SHA-256 of the
  verified client certificate's public key, so an application on net-io can
  map a mutual-TLS peer to a principal (D-120, D-122).
- Go interop both ways (`tests/go.rs`, `tests/interop/go`), run in CI
  (D-118).
- The consumers' shapes end to end (`tests/consumers.rs`): a net-io server in
  direct mode with two sites, ALPN, tickets, and reloads under traffic; a
  pinned back-channel; STARTTLS against a scripted server, and against Postfix
  in CI (D-119).
- `docs/OPERATIONS.md`: certificates, reloads, expiry, tickets, policies,
  turning TLS 1.2 off, and what to watch.

### Changed

- The `net-io` dependency requires net-io `>= 0.7, < 0.8` (was `>= 0.4`),
  for the peer key hash (D-122). Applications on net-io 0.4 to 0.6 stay on
  tls-net 0.7.

### Documentation

- `docs/PERFORMANCE.md`: on net-io 0.7.1 an idle connection costs half what
  one on tokio-rustls does, cold or after traffic; the idle-memory target is
  met (D-123).

---

## [0.7.1] - 2026-11-08

### Changed

- The `net-io` dependency accepts net-io `>= 0.4, < 0.8`, so applications on
  net-io 0.7 can use tls-net (D-121). No code change.

### Documentation

- `docs/PERFORMANCE.md`: idle memory on net-io 0.7.0.

---

## [0.7.0] - 2026-11-08

Hardening. No API change.

### Fixed

- A ClientHello in a record with legacy version `0x0300` (or any `0x03XX`
  outside `0x0301` to `0x0303`) was refused with no alert; RFC 5246
  appendix E.1 requires a server to accept it, and rustls does (D-110).
- After a failure, a session could ask rustls to read further input, and a
  second malformed record then made rustls queue a second fatal alert: a
  panic in debug builds (rustls's `debug_assert!`), from bytes a peer
  sends. A failed session now only hands out what rustls queued (D-111).

### Added

- Attack tests for every part of the threat table's planned tests (T-1
  downgrade sentinel, T-4 groups rewritten in transit, T-6 expired,
  self-signed and revoked certificates, T-13 slot release at net-io's
  deadline, T-22 50-certificate and 1 MiB chains, T-25 timing, and more).
- Fuzz seeds from real clients and servers (`fuzz/seeds/`) and
  `fuzz/run-24h.sh`; `perf/soak.sh` for the NFR-21 soak, and
  `tests/leak.rs`, which checks that reloads, ticket rotations, and
  handshakes leave the live heap where it started.
- A conformance workflow running testssl.sh and tlsfuzzer weekly; Miri in
  CI.
- `fuzz/watchdog.sh`: long fuzz runs detect hangs by progress, not by
  libFuzzer's wall-clock timeout (D-115).
- `docs/SECURITY.md`: threat model, defences, tests, costs, and the
  hardening record.

---

## [0.6.0] - 2026-11-06

Measurement and tuning. No API change.

### Added

- Benchmarks (criterion) for every target in `dev/PLAN.md` section 9:
  handshakes, records, `accept`, key custody, ClientHello parsing and
  fingerprints, reload, tickets, and SNI lookup. A paired bench alternates
  tls-net with rustls's unbuffered connection built from the same
  configurations, and a memory bench counts heap use and allocations.
- `perf/`: an unpublished workspace that compares tls-net on net-io's reactor
  with tokio plus tokio-rustls and tokio plus tokio-openssl over loopback
  (interleaved rounds, rate and server CPU per operation, idle-connection
  memory).
- `docs/PERFORMANCE.md`: hardware, method, results, and open gaps.

### Changed

- An idle server session holds its SNI and peer identity on the heap: 257
  bytes over rustls's own state, down from 656.
- Ticket sealing makes one allocation and takes the key ring's lock once.
- `accept` no longer clones a reference for the handshake slot (61 ns).
- The peer identity is built when first read, not at every handshake.
  `HandshakeCompleted::peer_certificate` reports whether the peer sent a
  certificate.

## [0.5.0] - 2026-11-04

Feature complete: observation, FIPS, the platform verifier, ticket key
hand-off across restarts, and the remaining debugging and fingerprint options.

### Added

- Observation: `TlsObserver`, `TlsEvent` (handshake completed and failed,
  hello captured and refused, reload applied and refused, certificate
  expiring, ticket key rotated, capacity reached), `HelloRefusal`;
  `ServerBuilder::{observer, hello_sampling}` and `ClientBuilder::observer`.
- `TlsServer::stats()` and `ServerStats`: lock-free counters for full,
  resumed, and failed handshakes, refusals, tickets, TLS 1.2 and post-quantum
  handshakes, and SNI disagreements.
- FIPS 140-3: feature `fips`, `Policy::fips()`, `TlsServer::is_fips()`,
  `TlsClient::is_fips()`; a Linux CI job builds and tests it.
- `TrustAnchors::platform()` (feature `platform-verifier`), tested against
  public sites on Linux, macOS, and Windows.
- Ticket key hand-off: `TlsServer::ticket_keys()`, `TicketKeyRingHandle::{epoch,
  export_sealed, import_sealed, rotate_now}`, `SealedTicketKeys`; tested
  between two processes.
- `Policy::summary()` and `PolicySummary` for logs and audits.
- `ja3_md5` and `FingerprintKinds::JA3_MD5` (feature `ja3-md5`), with MD5
  checked against RFC 1321.
- `TlsServer::as_rustls_configs` and `TlsClient::as_rustls_config` (feature
  `rustls-escape-hatch`, outside semver).
- `ServerBuilder::dangerous_key_log`, `ClientBuilder::dangerous_key_log`, and
  `KeyLogSink` (feature `dangerous-keylog`); refused with FIPS.
- `docs/PLATFORM-NOTES.md`.
- Attack tests T-8 (no key bytes in any `Debug` or `Display`), T-21 (opt-in
  pin comparison timing), T-23 (no banned crate in the tree), T-24 (sealed
  keys refused when wrong, tampered, or old), T-27 (half-open handshakes).
- STARTTLS tests against a scripted relay and a public relay.

### Changed

- `Fingerprint` has a `ja3_md5` field (always `None` without the feature).

## [0.4.0] - 2026-11-04

Extended: mutual TLS, pinned identities, host policies, hot reload, session
tickets, fingerprints, key-vault custody, expiry reports, and OCSP staples.

### Added

- Mutual TLS: `ClientAuth::{none, optional, required, pinned}` with
  `with_crls` and `hide_ca_names`; `ClientBuilder::client_certificate`;
  `PeerIdentity` in `HandshakeInfo::peer` on both sides.
- Pins: `ServerIdentity::Pinned { name, spki_sha256, require_chain }` and
  `ClientAuth::pinned`, on top of real handshake signature checks (T-6b);
  `spki_sha256`, `certificate_der_from_pem`.
- CRLs: `Crls::{from_pem, from_der}`, `RevocationPolicy`, `ClientBuilder::crls`.
- Host policies: `ServerBuilder::host(names, HostPolicy)` with their own ALPN,
  `AlpnPolicy::Required`, client authentication, and policy.
- Reload: `TlsServer::{reload_from_pem, reload_from_files, reload_handle,
  reader, version}`, `ReloadHandle::publish`, `ReloadOutcome`, `ServerReader`.
  Ticket keys and the session cache survive a reload.
- Session tickets under a key ring: `TicketMode::{Off, Ephemeral, Ratchet,
  Derived}`, `TicketSeed`, `ServerBuilder::{tickets, session_cache}`;
  XChaCha20-Poly1305 tickets with lazy rotation.
- Fingerprints and the hook: `Ja4`, `ja4_raw`, `ja4_original`, `ja3_string`,
  `Fingerprint`, `FingerprintKinds`, `HelloHook`, `HelloContext`,
  `HelloVerdict`; `ServerBuilder::{hello_hook, fingerprints, hello_limits}`;
  `ServerSession::fingerprint`.
- Key-vault custody: `KeySource::Vault` with `KeyCustody::{Resident,
  PerSignature}`.
- `TlsServer::expiry_report`, `ExpiryReport`, `CertificateInfo`, `ExpiryState`,
  `KeyType`; `ServerBuilder::ocsp_staple`; `allow_group_readable_key`,
  `validity_skew`; `TlsServer::sni_disagreements`.
- loom models (snapshot, capacity gate, ticket ring) and a CI job; fuzz target
  `ticket_open`; JA4 known-answer test against FoxIO's published example.

### Changed

- `KeySource` is `Clone`, not `Copy` (the vault variant holds an `Arc`).
- `HelloLimits::max_ciphers` accepts 1 to 1,024 (D-072).
- key-vault is built with page locking and wiping on (D-069).

## [0.3.0] - 2026-11-04

Core. tls-net serves and connects over TLS 1.3 and TLS 1.2 through rustls's
sans-IO API, and plugs into net-io as its TLS engine.

### Added

- Tier 1: `server_from_pem`, `server_from_files`, `client`, `client_with_ca_pem`,
  `TlsServer::accept`, `TlsClient::connect`, `TlsClient::start_after_plaintext`
  (STARTTLS with injection refusal).
- `ServerBuilder` (`certificate`, `certificate_for`, `certificate_der`,
  `unknown_name`, `alpn`, `policy`, `limits`, `load_limits`) and `ClientBuilder`
  (`trust`, `policy`, `alpn`, `resumption`, `send_sni`, `limits`).
- `Policy` with the presets `compatible`, `modern`, `internal`, `client_default`;
  `Version`, `CipherSuite`, `Group`, `SignatureScheme` with wire codes.
- `ServerSession` and `ClientSession`: `step`, `encrypt`, `close`, `on_eof`,
  `info`, `input_capacity_required`, `set_tag`, `error_code`, `alert`; `Progress`,
  `Event`, `CloseKind`, `SessionState`, `OUTGOING_MIN`, `INCOMING_MIN`,
  `MAX_RECORD_PAYLOAD`.
- Certificate loading with every check: size gate, Unix key file permissions,
  PEM labels (encrypted keys named), one key only, key match, validity with skew,
  SAN name coverage (RFC 9525 wildcards), key size and type, SHA-1 refusal, EKU,
  chain order. `KeySource::{Pem, Der, File}`, `LoadLimits`.
- SNI: exact and single-label wildcard names, ECDSA and RSA certificates for one
  name, default certificate or a 7-byte `unrecognized_name` refusal that is the
  same for every name; `normalize_server_name`.
- ClientHello parser: `HelloParser`, `HelloParse`, `ClientHelloView`,
  `HelloLimits`, `is_grease`; zero-copy across up to 16 records, every budget
  checked before work.
- Handshake budgets (`HandshakeLimits`): capacity gate per server, inbound
  handshake bytes, peer chain length and size.
- `TlsError` with codes `TLS-0000` to `TLS-0050`, `ErrorCategory`, `Action`,
  `public_message`; `CertificateProblem`, `RefuseReason`.
- `TrustAnchors::{mozilla, from_pem, from_der}`, `ServerIdentity::{Dns, Ip}`,
  `DnsName`, `HandshakeInfo`, `HandshakeKind`, `default_provider_name`.
- The net-io adapter (feature `net-io`, now on by default): `TlsServer` is a
  `net_io::TlsAcceptor`, both sessions are `net_io::TlsSession`, for net-io
  0.4 to 0.6.
- Examples `https_server_blocking` and `https_get`; tests for every load-time
  check, attack tests for T-1, T-2, T-3, T-5, T-6, T-7, T-9, T-13, T-14, T-17,
  T-20, T-22, T-25, T-28, a counting-allocator test, property tests, an
  end-to-end net-io test, opt-in interop tests against OpenSSL and curl and
  public sites, and five fuzz targets.

### Changed

- The ClientHello parser, the net-io adapter, and the STARTTLS helper shipped in
  this release instead of 0.4 and 0.5 (D-036 to D-038).
- Exporters and channel binding move to the rustls 0.24 adoption: rustls 0.23's
  unbuffered connections have no exporter (D-052).
- Application data that arrives in the same flight as the peer's Finished is
  delivered after `HandshakeComplete`, never before (D-066).

## [0.2.0] - 2026-11-04

Design lock. The public API from `0.3.0` to `1.0.0` is written down; no TLS code
ships yet. This is the first release on crates.io.

### Added

- `docs/API.md`: every public item by tier and grade, with signatures, errors and
  their codes, cost targets, and examples per use case.
- `dev/PLAN.md`: requirements FR-1 to FR-50 and NFR-1 to NFR-24, design (the step
  loop over rustls's unbuffered API, certificate checks, SNI host groups, reload,
  the ticket key ring, ClientHello parsing and fingerprints), threats T-1 to T-28
  with defences, tests, and costs, performance targets, and decisions D-004 to
  D-051.
- Cargo features, each wired to its dependency: `aws-lc` (default), `ring`,
  `prebuilt-nasm`, `webpki-roots` (default), `platform-verifier`, `key-vault`
  (default), `net-io`, `ja3-md5`, `rustls-escape-hatch`, `dangerous-keylog`.
- Dependencies: rustls 0.23.46 (default features off), aws-lc-rs, webpki-roots,
  rustls-platform-verifier, crypt-io 1.2.2, key-vault 1.1, net-io (0.4 to 0.6).

### Changed

- Crypto provider decision: aws-lc-rs by default, ring as a feature (was ring),
  because ring has no post-quantum key exchange group (D-004).
- Client roots decision: bundled Mozilla roots by default, the OS store as a
  feature (was the OS store first) (D-005).
- `dev/ROADMAP.md` follows the specification: 0.3 core, 0.4 extended, 0.5 feature
  complete, 0.6 optimisation, 0.7 hardening, 0.8 alpha, 0.9 beta, a 0.9.x polish
  series, then 1.0. The ClientHello parser, the net-io adapter, and the STARTTLS
  helper move to 0.3 (D-036 to D-038).
- `deny.toml` bans openssl, openssl-sys, native-tls, tokio, async-std, and
  rustls-pemfile; allows CDLA-Permissive-2.0 for webpki-roots only; checks the
  supported targets only.

## [0.1.0] - 2026-10-13

The scaffold and the plan. No functional code yet.

### Added

- Crate manifest (edition 2024, MSRV 1.85, no dependencies), `Apache-2.0 OR MIT`
  license, README, REPS, CI (Linux, macOS, Windows on stable and 1.85; audit
  and deny), `deny.toml`, `clippy.toml`, `rustfmt.toml`, `.gitattributes`.
- `dev/PLAN.md` (purpose, scope, architecture, threats, ecosystem, open
  decisions, decision log), `dev/DIRECTIVES.md`, and `dev/ROADMAP.md`.

[Unreleased]: https://github.com/jamesgober/tls-net/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/jamesgober/tls-net/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/jamesgober/tls-net/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/jamesgober/tls-net/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/jamesgober/tls-net/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/jamesgober/tls-net/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/jamesgober/tls-net/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/jamesgober/tls-net/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/jamesgober/tls-net/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/jamesgober/tls-net/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/jamesgober/tls-net/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/jamesgober/tls-net/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/jamesgober/tls-net/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/jamesgober/tls-net/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jamesgober/tls-net/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jamesgober/tls-net/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jamesgober/tls-net/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jamesgober/tls-net/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jamesgober/tls-net/releases/tag/v0.1.0
