<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>tls-net</b><br>
    <sub><sup>ARCHITECTURE</sup></sub>
</h1>
<div align="center">
    <sup>
        <a href="../README.md" title="Project Home"><b>HOME</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./API.md" title="API Reference"><b>API</b></a>
        <span>&nbsp;│&nbsp;</span>
        <span>ARCHITECTURE</span>
        <span>&nbsp;│&nbsp;</span>
        <a href="./OPERATIONS.md" title="Operations"><b>OPERATIONS</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./SECURITY.md" title="Security"><b>SECURITY</b></a>
    </sup>
</div>
<br>

How tls-net is built: what each part does, how a connection moves through it, and the rules the code keeps. The reasons behind each choice are in the decision log of [`../dev/PLAN.md`](../dev/PLAN.md) (`D-nnn` below).

<sub>Copyright &copy; 2026 <strong>James Gober</strong>.</sub>

---

## Contents

- [What tls-net is](#what-tls-net-is)
- [Rules the code keeps](#rules-the-code-keeps)
- [Modules](#modules)
- [A server connection over TCP](#a-server-connection-over-tcp)
- [The session state machine](#the-session-state-machine)
- [A server connection over QUIC](#a-server-connection-over-quic)
- [Configuration, snapshots, and reload](#configuration-snapshots-and-reload)
- [Resumption](#resumption)
- [Budgets and the capacity gate](#budgets-and-the-capacity-gate)
- [The client](#the-client)
- [Channel binding](#channel-binding)
- [The net-io seam](#the-net-io-seam)
- [Errors and observation](#errors-and-observation)
- [Testing](#testing)

---

## What tls-net is

A thin layer over rustls that turns TLS into something a server or client can drive with plain byte buffers: load certificates safely, pick a policy, accept or connect, and call `step`. rustls does the TLS state machine and the cryptography, through its aws-lc-rs provider (post-quantum X25519MLKEM768 first by default) or ring. tls-net adds what rustls leaves to the application: certificate and key intake with checks, SNI and host groups, hot reload, session tickets with key rotation and hand-off, a ClientHello parser with fingerprints and a hook, budgets against resource exhaustion, events and counters, and adapters for net-io and QUIC.

tls-net does no I/O of its own. A driver (net-io, a `TlsStream` over a blocking socket, or a QUIC transport) moves bytes; tls-net turns them into events.

## Rules the code keeps

- `#![forbid(unsafe_code)]`.
- No TLS or cryptography implemented here: rustls and its provider do both. tls-net calls a primitive directly in two places: the QUIC Retry tag (D-155), and the channel binding value over TCP, from a secret rustls hands out, until rustls 0.24 (D-163).
- No rustls type in the public API, except behind `rustls-escape-hatch`, outside semver.
- The crypto provider is chosen by feature and passed to every rustls configuration; the process-wide default is never read or installed (D-043, T-28).
- Every byte from the network is budgeted before it is parsed or kept (T-14, T-27).
- Nothing secret reaches `Debug`, `Display`, an event, or an error (T-8, T-20).
- A configuration is built and checked completely before it can serve; a reload that fails leaves the old one in place.

## Modules

```
src/
  lib.rs          crate docs, Tier 1 functions (server_from_pem, client, ...), re-exports
  error.rs        TlsError with stable codes TLS-nnnn, ErrorCategory, Action
  provider.rs     the build's provider; never a process default
  policy.rs       Policy and its presets, versions, suites, groups, schemes
  pem.rs, der.rs  size-gated PEM and DER intake; a bounded DER reader for reports and identity
  certs.rs        a certificate entry: chain, key, names, validity, OCSP; load-time checks
  custody.rs      keys held in key-vault (feature key-vault)
  expiry.rs       the expiry report and its thresholds
  sni.rs          the SNI table, host groups, HostScope
  snapshot.rs     versioned publish and read of a configuration (loom-tested)
  sync.rs         std or loom primitives
  server.rs       TlsServer, ServerBuilder, ReloadHandle, HostPolicy, the capacity gate
  client.rs       TlsClient, ClientBuilder, TrustAnchors, ServerIdentity, STARTTLS
  verify.rs       pinned verifiers, CRLs, client authentication
  session.rs      ServerSession and ClientSession: the step loop over rustls's unbuffered API
  stream.rs       TlsStream over any blocking Read + Write
  binding.rs      RFC 9266 channel binding over TCP: the per-connection key-log capture
  hello.rs        the ClientHello parser (TLS records or QUIC CRYPTO data)
  kx.rs           the server's key exchange group choice and the one-group copies
  fingerprint.rs  JA4, JA3; md5.rs for the JA3 label (feature ja3-md5)
  hook.rs         the hello hook
  tickets.rs      the ticket key ring (ephemeral, ratchet, derived) and sealed hand-off
  identity.rs     HandshakeInfo, PeerIdentity
  limits.rs       HandshakeLimits
  observe.rs      TlsObserver, TlsEvent, ServerStats
  seam.rs         the net-io seam (feature net-io)
  quic.rs         QUIC handshakes and packet keys (feature quic)
```

Modules are private; public items are re-exported at the crate root, except `tls_net::quic`.

## A server connection over TCP

```
driver reads bytes -> ServerSession::step(input, output)
  state Hello:
    parse_client_hello(input)                 budgets first, zero copy
      Incomplete -> NeedInput                 nothing consumed
      malformed  -> Err, no alert             (D-013, D-014)
      Complete(view)
        -> fingerprints (only the kinds enabled)
        -> hello hook -> Refuse -> Err(Refused), no alert
        -> normalised SNI -> host group       unknown name: unrecognized_name, or the default certificate
        -> the group's rustls ServerConfig, or its copy with the one key exchange
           group chosen from the hello (TLS 1.3, D-165) -> UnbufferedServerConnection
  state Handshake / Established:
    loop over rustls's states, encoding records into output and handing out plaintext
  at completion:
    the group's rules again (ALPN, client certificate on resumption), the peer chain's budget
```

`step` returns one `Event` per call: `NeedInput`, `Transmit`, `HandshakeComplete`, `Data(slice)`, `PeerClosed`, `Closed`. `consumed` bytes leave the front of the input after the event is handled; `written` bytes at the start of the output are sent. A failure with an alert to send comes back as `Transmit` first and the error on the next call (D-051). The buffers' minimum is one maximum wire record, 18,437 bytes; `input_capacity_required` says when a larger hello or chain needs more.

## The session state machine

```
Hello --hello accepted--> Handshake --done--> Established --peer close_notify--> HalfClosed
  |                          |                    |                                  |
  +-- refused / malformed ---+-- error --+        +-- close() --> Closing -----------+--> Closed
                                         v
                                       Failed (terminal; later calls return SessionFailed)
```

A client session starts in `Handshake`, since it writes the ClientHello. A call in the wrong state returns `WrongState` and does not reach rustls. A session drops its configuration snapshot once its handshake ends, so a reload frees the old keys as soon as the last handshake under them finishes (D-146).

## A server connection over QUIC

`TlsServer::accept_quic` returns a `QuicSession` that takes CRYPTO data rather than TLS records. The ClientHello is buffered until whole and parsed by the same parser (as a bare handshake message), then goes through the same hook, SNI table, host groups, budgets, and checks at completion; only then is rustls's QUIC connection made, with the group's configuration. `write_handshake` hands out the bytes to send and a `KeyChange` at each new packet number space; `PacketKey`, `HeaderKey`, and `Secrets` wrap rustls's keys. The transport passes the space with each read, so a handshake message cannot span spaces (D-153 to D-159).

## Configuration, snapshots, and reload

A `ServerBuilder` collects certificates, policies, and limits; `build` loads and checks everything and produces a `ServerState`: one rustls configuration per host group, the SNI table, the hook, the limits. The state sits in a `Snapshot`: `accept` takes the current one (one lock, or one atomic load through a `WorkerAcceptor`), and a reload publishes a new one built the same way. Sessions in progress keep the snapshot they started with; new sessions get the new one. What lives for the server's lifetime (the capacity gate, the ticket ring, the session cache, the counters) is shared across snapshots.

Host groups: group 0 is the server's own settings; each `HostPolicy` adds a group with its own client authentication, ALPN, and policy. The group comes from tls-net's own parse of the SNI. Because a client can send another name or none, the HTTP layer checks each request's `Host` with `HostScope::permits` (D-143).

## Resumption

TLS 1.3 tickets are sealed by tls-net's ticket ring (`TicketMode`): ephemeral keys, a ratchet that moves forward each period and cannot be run backwards, or keys derived from a seed shared by a fleet. A ticket carries its epoch and issue time; only the current and previous epochs open, and only within the advertised lifetime. Each host group binds its tickets and cache entries to its client-authentication rules, so a session cannot resume under weaker ones (D-125). A ring can be exported sealed and imported by the next process, so a restart keeps resumption.

## Budgets and the capacity gate

Before anything is parsed, `accept` takes a slot from the capacity gate (one atomic); at the limit it refuses with `HandshakeCapacity`. The slot goes back when the handshake ends, fails, or the session is dropped. The hello parser has budgets for its size, its records, and every list in it; the session has a byte budget for the whole handshake and limits on the peer's chain. A half-open connection holds no rustls state until its hello is accepted (T-27).

## The client

A `TlsClient` holds one rustls configuration, its trust anchors (Mozilla's, the platform's, or a PEM bundle), optional CRLs, a client certificate, and the resumption store. `connect` verifies the server's name and chain; `connect_to` takes a `ServerIdentity`, which can pin the server's key, with or without the chain. Each pin set gets its own configuration, kept so a pinned connection can resume. `start_after_plaintext` refuses bytes received before the upgrade (T-5).

## Channel binding

With `channel_binding(true)`, a TCP session gets its own copy of the host group's rustls configuration when its hello picks one, with a key log that accepts the exporter master secret and nothing else. At completion the 32-byte RFC 9266 value is derived from it with the suite's own rustls HKDF, and tls-net's copy of the secret is wiped; a failure or a dropped session wipes it too. rustls keeps its own, as it always does. Only the ALPN list is copied with the configuration; certificates, the session cache, and the ticket keys stay shared and resumption works as before. A QUIC session asks rustls's exporter. With rustls 0.24 the capture goes and rustls's exporter answers the same calls (D-163).

## The net-io seam

With feature `net-io`, `TlsServer` is a `net_io::TlsAcceptor` and both sessions are `net_io::TlsSession`s. The seam maps types only: no extra state, no allocation. net-io drives `step` under its handshake deadline, fills `ConnectionInfo::tls` from `info()` (including the verified client key's hash), and checks every `Data` slice lies inside its input. tls-net accepts net-io `>= 0.7, < 0.9` (D-158).

## Errors and observation

Every error is a `TlsError` with a stable code, a category that says whether to retry, an action, and a message safe to show a remote party. rustls's errors are mapped onto it; nothing secret is in any variant. A `TlsObserver` receives events (handshakes, refusals, reloads, expiry, ticket rotation) with sanitised fields; `stats()` reads lock-free counters.

## Testing

Unit tests sit with their modules; integration tests in `tests/` run servers against clients in memory, over loopback, on net-io, and against OpenSSL, curl, Go, and a real MTA. There is one attack test per threat (`docs/SECURITY.md`), property tests, loom models of the snapshot, the gate, and the ticket ring, Miri on the parsers, eleven fuzz targets, and the edge-case checklist in [`../tests/EDGE-CASES.md`](../tests/EDGE-CASES.md). Benchmarks in `benches/` compare tls-net with rustls alone, measured in alternation (`docs/PERFORMANCE.md`).
