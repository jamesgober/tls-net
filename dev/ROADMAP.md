# tls-net - Roadmap

> Path from scaffold to a stable 1.0. Hard parts are front-loaded; each phase has hard exit criteria.
> Design and decisions: [`PLAN.md`](./PLAN.md). Public API by version: [`../docs/API.md`](../docs/API.md).
>
> **Anti-deferral rule:** no listed hard task moves to a later phase unless this file records the move and the reason.

## v0.1.0 - Scaffold (DONE, 2026-10-13)
- [x] Manifest, README, CHANGELOG, REPS, dual license, CI, deny, clippy, rustfmt, DIRECTIVES, ROADMAP, PLAN.

## v0.2.0 - Design lock
Exit: every public item written in `docs/API.md` with signatures, errors, and version; every open decision answered and logged; verification items V-1 to V-6 answered against rustls 0.23.46; seam shape matched to net-io's published seam; `deny.toml` updated; every planned feature declared and wired to its dependency; CI builds the full tree on Linux, macOS, Windows, stable and 1.85.
- [x] `docs/API.md`: the whole public API 0.3 to 1.0, by tier and grade.
- [x] Decisions D-004 to D-049 in `PLAN.md` (open decisions O-1 to O-25, V-1 to V-6, and what the rustls source showed).
- [x] Features declared: `aws-lc`, `ring`, `prebuilt-nasm`, `webpki-roots`, `platform-verifier`, `key-vault`, `net-io`, `ja3-md5`, `rustls-escape-hatch`, `dangerous-keylog` (`fips` waits for 0.5, D-042).
- [x] `deny.toml`: bans, CDLA exception for webpki-roots, supported targets.
- [x] First crates.io publish (D-006).

## v0.3.0 - Core
Exit: a tls-net server serves HTTPS to curl and OpenSSL `s_client` over the loopback harness with SNI (several certificates), ALPN, `compatible` and `modern`; the tls-net client completes handshakes to public sites with Mozilla roots and to a private CA; every load-time check of PLAN 6.5 has a test; error mapping complete for the implemented paths; a counting allocator proves zero allocations in tls-net code on the established path; a real net-io server carries HTTPS through the adapter.
- [x] Policy, presets, enums, provider selection, `NoProvider` mode.
- [x] PEM and DER intake, DER field reader, certificate entries with all checks.
- [x] ClientHello parser with budgets (moved from 0.4, D-037).
- [x] SNI table, unknown-name refusal, host groups (one group until 0.4).
- [x] `ServerSession`, `ClientSession`: the step loop, the D-035 copy, budgets, capacity gate.
- [x] Tier 1: `server_from_pem`, `server_from_files`, `client`, `client_with_ca_pem`, `accept`, `connect`, `connect_to`.
- [x] `start_after_plaintext` (moved from 0.5, D-038).
- [x] net-io adapter behind `net-io` (moved from 0.5, D-036); compile check against net-io 0.4.0 and the newest.
- [x] Attack tests for T-1, T-2, T-3, T-5, T-6, T-7, T-9, T-13, T-14, T-17, T-20, T-22 (client side), T-25, T-28.
- [x] Fuzz targets `hello_parse`, `der_fields`, `pem_intake`, `session_step_server`, `session_step_client` (built in CI; two minutes each without findings, D-060).
- [x] Interop: OpenSSL 3.0 and 3.5 `s_client` (TLS 1.3 with X25519MLKEM768, X25519, P-256, P-384; TLS 1.2), curl; public sites with the Mozilla roots (D-058).

## v0.4.0 - Extended
Exit: mutual TLS end to end (pinned CA and pinned SPKI with signature checks; T-6b passes); reload under load with zero failed handshakes (1,000 handshakes per second, a reload every second, 10 minutes); ticket ring in all three modes with resumption across a reload; JA4 and JA3 with known-answer tests; the hook refuses by fingerprint; key-vault custody in both modes; expiry report; OCSP static staple; exporters and channel binding.
- [x] Tier 1: `reload_from_pem`, `reload_from_files`, `expiry_report`.
- [x] Tier 2: `client_auth`, `ClientAuth` (struct, D-067), `HostPolicy`, `AlpnPolicy`, `hello_limits`, `tickets`, `TicketMode::*`, `session_cache`, `ocsp_staple`, `Crls`, `RevocationPolicy`, `ServerIdentity::Pinned`, `ReloadHandle`, `ExpiryReport`, `PeerIdentity`, `KeySource::Vault`, `KeyCustody::*`, `ClientBuilder::{client_certificate, crls}`; tests for `Policy::internal`, `require_post_quantum`, `max_fragment_size`.
- Moved: `export_keying_material` and `channel_binding` to the rustls 0.24 adoption, at the latest 0.9 (D-052: rustls 0.23's unbuffered API has no exporter).
- [x] Tier 3: `ServerReader`, `ClientHelloView` accessors, `HelloHook`, `Fingerprint`, `Ja4` (FoxIO known answer), `ja4_raw`, `ja4_original`, `ja3_string`.
- [x] loom tests for the snapshot, capacity gate, and ticket ring (D-080).
- [x] Attack tests T-4, T-6b, T-10, T-11, T-12, T-15, T-16, T-18, T-19, T-22 (server side); T-2 and T-7 since 0.3.
- [x] Fuzz target `ticket_open`.
- Moved: the 10-minute reload-under-load run at 1,000 handshakes per second to the 0.7 soak (D-081); the default suite runs a scaled version.

## v0.5.0 - Feature complete
Exit: smtp-net-shaped STARTTLS and implicit TLS flows against a scripted relay and an external relay with verification; outbound HTTPS from a client; hand-off export and import between two processes keeps resumption; observer events and stats; FIPS build passes `is_fips()` in a Linux CI job; platform verifier on all three OSes; every P0, P1, P2 item shipped or moved with a recorded reason.
- [x] Tier 2: `observer` (server and client, D-089), `TlsObserver`, `TlsEvent`, `ServerStats`, `is_fips`, `Policy::fips` (D-084), `TrustAnchors::platform`, `Policy::summary`.
- [x] Tier 3: `TicketKeyRingHandle::{export_sealed, import_sealed, epoch}` (Ratchet only, D-085), `ja3_md5`, escape hatch, `dangerous-keylog`.
- [x] `TicketKeyRingHandle::rotate_now` (moved from 0.7, D-086).
- [x] `docs/PLATFORM-NOTES.md`.
- [x] Attack tests T-8, T-21 (opt-in timing, D-092), T-23, T-24, T-27.
- [x] Hand-off between two processes and the platform verifier on all three operating systems (D-093); STARTTLS against a scripted relay and a public relay.

## Standing: net-io releases
When net-io publishes a release outside the seam range (`>= 0.7, < 0.9` today, D-036, D-122, D-158), read its changelog for seam changes and ship a tls-net patch release that widens the range (or adapts the seam) without waiting for the next milestone, so serve-net and smtp-net can move with net-io. The `net-io-range` CI job keeps checking the lowest release of the range.

## v0.6.0 - Optimisation
Exit: every bench of PLAN section 9 with committed baselines; the end-to-end comparison against tokio plus tokio-rustls published; the 20% target met, or the gap explained with a plan, and 0.6 does not close until it is met; per-signature custody cost measured; `docs/PERFORMANCE.md` written.
- [ ] No new API; internal changes only.
- [x] Benches of PLAN section 9, the paired comparison with rustls, and the loopback harness (`perf/`) against tokio-rustls and tokio-openssl (D-097 to D-099, D-103).
- [x] tls-net's own overhead within its targets: handshakes within 3% of rustls on Windows and Linux, `encrypt` within 50 ns, `step` within 100 ns plus the D-035 copy, no allocation per record, 257 bytes per idle connection (D-096, D-100, D-102, D-104).
- [x] End-to-end bulk at least 1.2 times tokio-rustls in rate and in CPU per byte (D-105).
- [ ] End-to-end handshakes at least 1.2 times tokio-rustls in CPU per handshake (rate already 1.45x). Waits on net-io 0.8: coalesced sends and accept in the worker (net-io D-180). Carried to the 1.0 gate (D-106).
- [x] Memory per idle connection at least 30% below tokio-rustls, and no TLS connection ceiling below `max_connections`. Met on net-io 0.7.1: 5,884 bytes after traffic against 11,680 (0.50x), 9,000 connections open (D-123).

## v0.7.0 - Hardening
Exit: every fuzz target seeded with real ClientHellos (D-060) and run for 24 hours without an open finding; attack tests T-1 to T-28 green; tlsfuzzer server scripts and testssl.sh clean for the supported features (weekly CI job); soak of NFR-21 without memory growth; Miri and loom green; `docs/SECURITY.md` written.
- [x] No new API.
- [x] Fuzz seeds from real clients and servers (D-108); 24-hour runs of all six targets. Findings fixed: D-111.
- [x] Threat audit: every attack test checked against its planned test; gaps closed; T-1 to T-28 each have a test (docs/SECURITY.md).
- [x] testssl.sh and tlsfuzzer in a weekly conformance workflow (D-109). Finding fixed: D-110.
- [x] Miri in CI (D-112); loom green.
- [x] NFR-21 soak (`perf/soak.sh`), 6 hours; 24 hours belongs to the 1.0 gate (D-108).
- [x] `docs/SECURITY.md`.

## v0.8.0 - Alpha (DONE, 2026-11-08)
Exit (D-039): the consumers' shapes run in this repository against real binaries: a serve-net-style net-io server in direct mode, a back-channel pair with mutual TLS, an smtp-net-style STARTTLS client against a local MTA; interop with curl, OpenSSL, and Go in CI; `docs/OPERATIONS.md` written; every finding fixed test-first.
- [x] Go interop both ways in CI (D-118).
- [x] Consumer shapes in `tests/consumers.rs`: direct mode, a pinned back-channel, STARTTLS against a scripted server and Postfix in CI (D-119).
- [x] `docs/OPERATIONS.md`.
- [x] Finding D-120 fixed: net-io's `TlsInfo` carries the verified client key hash, so a back-channel server can tell its peers apart (D-122).
- [x] API changes only from findings, each logged: none in tls-net's API; D-122 sets one more net-io field.

## v0.9.0 - Beta (DONE, 2026-11-08)
Exit: rustls 0.24 (or the next stable line) adopted if released (D-007), with exporters and channel binding (D-052); adversarial review in a dedicated session with every finding fixed test-first; API review against `docs/API.md`; `docs/OPERATIONS.md` and `docs/PLATFORM-NOTES.md` complete. API frozen at 0.9.0.
- [x] rustls 0.24: not released as stable (0.24.0-dev.2 only); 0.9 stays on 0.23.46, exporters and channel binding come with 0.24 as additive API (D-124).
- [x] Adversarial review, every finding fixed test-first: three independent reviewers by area, two high, two medium, nine low, all fixed (D-125 to D-137, T-29, T-30; `docs/SECURITY.md`).
- [x] API review against `docs/API.md`: every public item documented and every documented item present except the exporters (D-124); `Ja4::parse` replaces an undocumented `Ja4::from_str`, `ClientHelloView::server_name_raw` added (D-138).
- [x] `docs/OPERATIONS.md` and `docs/PLATFORM-NOTES.md` complete (resumption and reloads, the internal preset, hand-off clocks, pinned identities on platform anchors).

## v0.9.x - Pre-1.0 polish
Exit: a 1.0 readiness note (`docs/STABILITY-1.0.md` draft) that lists, item by item, what is met and what still needs James.
- [x] Revisit every gap and every deferred item in this file and in `PLAN.md`; close each or record why it waits for after 1.0 (0.12.0: each open item below now says what it waits for).
- [ ] An unexplained failure: once in CI's interop job on PR 9 (run 42558963453), `test_back_channel_principal_per_peer` got `UncleanClose` on the first peer, 70 ms after the test started; it passed on the rerun, in every other job, and locally (170 runs on WSL; 600 more at 0.9.1 on two CPUs under load). What 0.9.1 found: a TLS 1.3 client completes before the server checks its certificate, so any server-side refusal reaches the client as a reset on its first write, which the test helper reported as `UncleanClose` (the refused-key case of `test_back_channel_pinned_client_key` does exactly this). So the failure is most likely the server refusing a valid peer, not a transport fault. Ruled out: the read timeout (70 ms), port sharing (net-io sets `SO_REUSEPORT` only for per-worker listeners), descriptors leaking into the spawned curl, OpenSSL and Go (close-on-exec), net-io releasing buffers with bytes in them (it waits until all ciphertext is consumed), the handshake capacity (1,024) and net-io's buffer budget (64 MiB). The test now prints the server's events and handler errors, the socket error behind `UncleanClose`, and the server's alert when one arrived before the reset (D-139); the next failure names the refusal. Not a release blocker: nothing yet points at tls-net's code; not closed until explained.
- [ ] Re-tune handshake and throughput performance against the 0.6 baselines; no regression over 5%.
- [ ] The end-to-end item carried from 0.6 (D-106): CPU per handshake against tokio-rustls, measured with `perf/` on the net-io release that ships coalesced sends and accept in the worker. Idle memory is met on net-io 0.7.1 (D-123).
- [x] Re-run the security checks (threat table, attack tests, dependency footprint, `cargo audit`, `cargo deny`): 0.12.0, over the 0.9.1 to 0.11.1 changes.
- [x] Check webpki-roots, rustls, and the provider for newer releases: every dependency is on its newest stable release at 0.9.1 (rustls 0.23.46, aws-lc-rs 1.19.0, ring 0.17.14, webpki-roots 1.0.11, rustls-platform-verifier 0.7.1); rustls 0.24 is still 0.24.0-dev.2.
- [x] The 1.0 readiness note: `docs/STABILITY-1.0.md` (draft, D-140).
- [x] The `import_sealed` fuzz target (added at 0.9.1, D-140): 24.1 hours, 737,121,304 executions, no finding (`docs/SECURITY.md`).
- [x] The edge-case list of PLAN section 10 written out next to the tests and checked off against them: `tests/EDGE-CASES.md`, 80 groups (0.12.0).
- [x] `alert()` and `HandshakeFailed::alert` report the alerts rustls sends for certificate refusals (D-139).

## v0.10.0 - Simplicity (DONE, 2026-11-11)
Exit: the API checked against the simplicity bar (Tier 1 covers about 80% of uses with plain `?`, names readable without the docs, one way to do each thing, `docs/API.md` in the house format with compiled examples); every finding fixed, breaking changes included (James, 2026-11-11), with a migration note.
- [x] Audit written down: `docs/STABILITY-1.0.md`, "Simplicity audit (0.10)", findings S-1 to S-7.
- [x] `TlsStream` with `connect_stream` and `accept_stream` (S-1, D-141).
- [x] Renames and removals S-2 to S-6 (D-142); `docs/MIGRATION-0.10.md`.
- [x] `docs/API.md` in the house format; every example in it and in the README compiled as a doctest (S-7).
- [x] Security fixes, each with a regression test (`docs/SECURITY.md`, "Fixed in 0.10"): host policies and `HostScope` (D-143, T-31), expiry thresholds (D-144), client CRLs (D-145), the snapshot a session holds (D-146), limit fields (D-147), builder order (D-148), the lazy identity (D-149), `Policy::versions` (D-150), ticket lifetime (D-151), ALPN for net-io (D-152), and four documentation errors.
- [ ] Not changed, with the reason: `TlsServer::accept`, the only accept net-io's `TlsAcceptor` can call, takes one uncontended lock per connection for the snapshot (about 60 ns against a 300 to 450 µs handshake). A lock-free cell needs either `unsafe` (forbidden here) or a per-thread cache keyed by server, whose cost and complexity are not yet justified by a measurement under contention. Measure with 8 or more net-io workers on a quiet machine with the 0.9.x performance re-tune; change it only if the lock shows.
- [ ] For net-io (not tls-net's code): a drain or maximum age for connections opened before a reload, so a rotated key's rules stop applying to long-lived connections. Since D-146 those connections no longer keep the old keys in memory.

## v0.11.0 - QUIC
Exit: quic-net can run a QUIC version 1 handshake through tls-net without a rustls type in its API (D-153); the RFC 9001 appendix A vectors pass byte for byte on both providers; a QUIC accept passes every gate a TCP accept does (T-32); fuzz targets for the QUIC hello and both session sides.
- [x] `quic` module: `accept_quic`, `connect_quic`, `QuicSession`, `KeyChange`, `PacketKey`, `HeaderKey`, `Secrets`, `initial_keys`, `retry_tag` (D-153 to D-157).
- [x] Tests: RFC 9001 A.2 to A.5, an in-memory handshake to 1-RTT with key updates, resumption, the refusals and alerts, the gates (`tests/quic.rs`); ring and aws-lc-rs in CI.
- [x] Fuzz targets `quic_hello_parse`, `quic_step_server`, `quic_step_client`, seeded from real handshakes.
- [ ] 0-RTT (`zero_rtt_keys`, `is_early_data_accepted`, `reject_early_data`) once quic-net runs the first handshake end to end.
- [ ] QUIC version 2 (RFC 9369) when quic-net needs it.

## v0.11.1 - net-io 0.8 (DONE, 2026-12-04)
- [x] net-io `>= 0.7, < 0.9` (D-158); the gate on net-io 0.7.1 and 0.8.7.
- [x] rustls 0.23.48: `QuicSession::read_handshake_in` with the packet number space (D-159); the ring provider's deprecation (D-160); QUIC refused without `TLS_AES_128_GCM_SHA256` (D-161).
- [x] `perf/` accepts the same net-io range, so the harness and tls-net share one net-io; it builds on net-io 0.8.7 unchanged.
- [ ] Post-quantum and ring: rustls deprecated its ring provider because ring has no ML-KEM. If rustls 0.24 drops it, the `ring` feature goes in the same tls-net release, with a migration note; if ring gains ML-KEM, the deprecation and the allow go.

## v0.12.0 - Pre-1.0 checks (DONE, 2026-12-04)
Exit: the edge-case checklist written and every group covered or explained; the security checks re-run over 0.9.1 to 0.11.1; `docs/ARCHITECTURE.md`; every open item in this file says what it waits for.
- [x] `tests/EDGE-CASES.md`; new tests for the parser's body checks, a HelloRetryRequest handshake, and the default certificate for an unknown name.
- [x] Security checks: audit and deny clean, footprint unchanged, D-143 to D-161 and T-31, T-32 tested.
- [x] `docs/ARCHITECTURE.md`.
- [x] Post-quantum key exchange: in place since 0.2 through the aws-lc provider (D-004). X25519MLKEM768 is first in every preset that allows it, `Policy::modern()` and `Policy::internal()` require it, `Policy::require_post_quantum` makes any policy require it, and `stats().post_quantum_handshakes` counts it. The ring provider has none, which is why rustls deprecated it (D-160).
- [ ] Waits on a quiet machine: the performance re-tune against the 0.6 baselines, CPU per handshake on net-io 0.8 (D-106), and the 24-hour soak. The shared build machine runs other work, which makes those numbers unreliable.
- [ ] Waits on another failure to learn from: the back-channel failure seen once in CI on PR 9; the test prints what it needs when it happens again (D-139).

## v0.13.0 - Post-quantum switch (DONE, 2026-12-04)
- [x] `Policy::allow_post_quantum` (D-162); the hybrid stays the default with classic fallback.
- [x] Interop with a stock rustls client and server, both ways, with and without post-quantum; a ring build negotiates classic groups (`tests/post_quantum.rs`).

## v0.13.1 - Key exchange after rustls 0.23.49
- [x] rustls 0.23.49 as the minimum; the client's key shares (D-164).
- [x] The server's group choice for TLS 1.3, over TCP and QUIC (D-165), with planted faults for each rule and condition.
- [x] Interop with stock rustls servers (X25519 only, P-384 first) and OpenSSL-like and Go-like clients (`tests/key_exchange.rs`).
- [ ] Measure the copies' memory and build time and the choice's per-hello cost on a quiet machine; replace the estimates in D-164 and D-165.

## v0.14.0 - Channel binding
Exit: RFC 9266 `tls-exporter` channel binding on TCP and QUIC sessions, off by default, TLS 1.3 only, equal byte for byte to rustls's own exporter on stock rustls peers both ways, with tls-net's copy of the secret wiped at completion, on failure, and on drop, and planted faults caught (D-163, T-33).
- [x] `channel_binding(true)` on both builders; `channel_binding()` on `ServerSession`, `ClientSession`, `TlsStream`, `QuicSession`; `ChannelBindingUnavailable` (`TLS-0049`), which says whether it is off or TLS 1.2.
- [x] How to use the value, with a right example and two wrong ones (`docs/API.md`).
- [x] Tests: `tests/channel_binding.rs`, `src/binding.rs`, `tests/quic.rs`, `tests/alloc.rs`; FIPS on CI; against Go both ways (`tests/go.rs`).
- [x] A daily advisory check on a fresh lock file (`audit.yml`).
- [x] Time per handshake with channel binding on and off, measured on a quiet machine: about 7 µs for both ends together when on (D-163).
- [ ] Where those 7 µs go: a profile, later. Not needed for this release: only connections with the switch on pay it.
- [ ] A way to read the value under net-io: `TlsInfo` needs a field for it, in a net-io release.
- [ ] With rustls 0.24 stable: rustls's exporter behind the same calls, the capture removed, and `export_keying_material` added (D-124).

## Measurement on CI
The shared machine is noisy, so CI measures (standing rule). `.github/workflows/bench.yml` builds the baseline (0.6.0 by default) and the commit under test in one job and runs them in turn, three rounds, reporting each row's median and spread: `paired` compares the ratio to rustls, `end-to-end` tls-net against tokio-rustls on net-io in rate and CPU per handshake. `.github/workflows/soak.yml` chains 5.5-hour runs of `perf/soak.sh`, one at a time, each taking the earlier runs' logs, until 24 hours are covered.
- [ ] Performance re-tune: the paired A/B against 0.6.0; no regression over 5%.
- [ ] CPU per handshake on net-io 0.8 against tokio-rustls (D-106): the end-to-end A/B.
- [ ] The 24-hour soak: no memory growth within a run, steady levels alike across runs, no failed handshakes.

## v1.0.0 - Stable (James's explicit go)
- [ ] Full audit recorded in `docs/STABILITY-1.0.md` (API, docs, tests, benchmarks, security).
- [ ] Every end-to-end target of PLAN section 9 met, including the two carried from 0.6 (D-106).
- [ ] DIRECTIVES section 3 item 10: direct mode of the first site and smtp-net have used the API end to end in production (two weeks on staging for direct mode; RC builds in production).
- [ ] API frozen until 2.0.

## After 1.0 (P3)
Early data (0-RTT) over TCP, kTLS secrets hand-over, raw public keys (RFC 7250), client-side ECH (RFC 9849), certificate compression (RFC 8879), Windows key file ACL check, dynamic record sizing. Each moves into a 1.x minor with a reason.
