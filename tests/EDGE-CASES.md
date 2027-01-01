# tls-net edge cases

The edge-case list of `dev/PLAN.md` section 10, written out next to the tests and checked off against them. Each group names the tests that cover it. Unit tests live in `src/`, integration tests in `tests/`; property tests are in `tests/properties.rs` and the fuzz targets in `fuzz/fuzz_targets/`. A group with no test says why.

Checked for 0.14.0: 82 groups (the plan counted 59 before QUIC and the groups added since), every one covered or with its reason.

## Parser (ClientHello)

| # | Group | Covered by |
|---|---|---|
| P-1 | Empty input and every prefix: `Incomplete` with the bytes needed, or an error; never a panic | `hello::test_parse_every_prefix_incomplete_or_error_never_panics`, `test_parse_incomplete_exact_after_header`; `prop_hello_parser_never_panics`, `prop_hello_parser_tls_prefix_never_panics`; fuzz `hello_parse` |
| P-2 | Not TLS: HTTP, PROXY protocol, SSLv2 hello | `hello::test_parse_refusals`, `handshake::test_not_tls_refused`, `net_io::test_net_io_server_refuses_plain_http` |
| P-3 | A first record that is not a handshake (alert, change cipher spec, data) | `hello::test_parse_refusals` |
| P-4 | Record versions: any `03,xx` accepted, other majors refused | `hello::test_any_03xx_record_version_accepted_d110`, `test_parse_refusals`, `handshake::test_hello_record_version_0x0300_completes_d110` |
| P-5 | Record length 0 or over 16,384 | `hello::test_parse_refusals` |
| P-6 | A hello split over records at every size, and over too many records | `hello::test_parse_split_every_record_size_same_view`, `test_parse_refusals`, `test_parse_budgets_at_n_minus_one_n_n_plus_one_t14`; `prop_hello_split_into_records_parses_the_same` |
| P-7 | Hello length: over `max_hello_bytes`, under the 38-byte minimum, declared before the bytes arrive | `hello::test_parse_refusals`, `test_parse_budgets_at_n_minus_one_n_n_plus_one_t14`, `test_quic_hello_refusals` |
| P-8 | Bytes after the hello inside its records | `hello::test_parse_trailing_bytes_refused` |
| P-9 | Body structure: session ID over 32 bytes, cipher list empty or odd, no null compression, extensions block length wrong | `hello::test_parse_body_structure_refusals` (0.12) |
| P-10 | Duplicate extensions; `pre_shared_key` not last | `hello::test_parse_refusals` |
| P-11 | SNI shapes: empty list, wrong type, two names, control bytes, an IP address as SNI | `hello::test_parse_bad_sni_shapes`, `attacks::test_t20_control_bytes_in_sni_treated_as_absent`, `hello::test_server_name_raw_is_the_bytes_as_sent` |
| P-12 | ALPN shapes: empty list, an empty name, a name past the list | `hello::test_parse_body_structure_refusals` (0.12) |
| P-13 | List budgets (suites, extensions, groups, ALPN, signature schemes, key shares) at n-1, n, n+1 | `hello::test_parse_budgets_at_n_and_n_plus_one`, `test_parse_budgets_at_n_minus_one_n_n_plus_one_t14`, `attacks::test_t14_malformed_hellos_refused_never_panic` |
| P-14 | GREASE values everywhere | `hello::test_is_grease_all_sixteen`, `fingerprint::test_ja4_*` |
| P-15 | Limits set outside their ranges | `hello::test_limit_assigned_out_of_range_is_held_to_its_range` |
| P-16 | A hello rustls would take but the parser refuses (`refuse_malformed(false)`) | `attacks::test_t14_lenient_hello_keeps_the_hook`, `attacks::test_rewrite_hello_unchanged_completes` |
| P-17 | QUIC hellos: the bare message, a record-framed one, every prefix, too large | `hello::test_quic_hello_parses_the_bare_message`, `test_quic_hello_refusals`, `quic::test_record_framed_hello_is_malformed_without_an_alert`; fuzz `quic_hello_parse` |

## Sessions and buffers

| # | Group | Covered by |
|---|---|---|
| S-1 | A handshake one byte at a time equals one in a single call | `handshake::test_handshake_byte_at_a_time_same_result`, `prop_any_chunking_delivers_the_same_plaintext` |
| S-2 | Output too small for the next record: `OutputFull` with the size, nothing written | `handshake::test_output_too_small_is_output_full`, `test_encrypt_output_too_small_writes_nothing` |
| S-3 | Input buffer smaller than a record or a large hello | `attacks::test_hello_over_several_records_reports_the_input_it_needs` |
| S-4 | Calls in the wrong state: encrypt before the handshake, write after close, any call after a failure | `handshake::test_encrypt_before_handshake_wrong_state`, `stream::test_stream_write_after_close_refused`, `handshake::test_not_tls_refused` (a step after the failure), `quic::test_alpn_mismatch_fails_with_alert_120` |
| S-5 | `close` with a short output buffer keeps `close_notify` | `attacks::test_close_with_a_short_output_keeps_close_notify` |
| S-6 | End of stream with and without `close_notify` | `handshake::test_unclean_eof_is_reported_t17`, `stream::test_stream_truncation_without_close_notify_is_an_error`, `test_stream_eof_during_handshake_is_unclean` |
| S-7 | Application data in the client's Finished flight | `handshake::test_data_in_the_finished_flight_comes_after_handshake_complete`, `net_io::test_net_io_request_in_the_finished_flight` |
| S-8 | A post-handshake message split over records | `attacks::test_t29_partial_post_handshake_message_leaves_encrypt_and_close_safe` |
| S-9 | Early data offered by a client | `extended::test_t10_early_data_never_reaches_the_application` |
| S-10 | HelloRetryRequest, with ALPN checked on the second hello | `handshake::test_hello_retry_request_completes_with_alpn` (0.12) |
| S-11 | One malformed record after a failure sends no second alert | `attacks::test_t14_second_bad_record_after_a_failure_sends_no_second_alert_d111`, `test_t14_junk_after_a_server_hello_fails_with_one_alert_d111` |
| S-12 | Maximum fragment size | `extended::test_max_fragment_size_limits_records` |
| S-13 | Handshake byte budget, the client-auth budget | `handshake::test_handshake_budget_exceeded`, `server::test_client_auth_budget_survives_other_limits` |
| S-14 | Traffic key usage limit (`KeyUsageExhausted`) | No test: rustls's limits are 2^23 records and more, so reaching one takes hours of traffic. The mapping is in `error::from_rustls` |
| S-15 | Blocking `TlsStream`: one-byte reads, large transfers both ways, transport errors | `stream::test_stream_*` |
| S-16 | The established path allocates only rustls's record buffers; a half-open session allocates nothing | `alloc::test_established_path_allocates_only_rustls_record_buffers`, `alloc::test_t27_half_open_session_allocates_nothing`, `session::test_peer_identity_built_only_when_read` (0.12) |

## Certificates and keys

| # | Group | Covered by |
|---|---|---|
| C-1 | Every key form: PKCS#8, PKCS#1, SEC1, DER and PEM | `certs::test_load_key_forms_all_accepted`, `pem::test_key_from_pem_forms`, `test_key_from_der_detects_form` |
| C-2 | No key, two keys, an encrypted key, bad base64 | `pem::test_key_from_pem_none_and_two`, `test_key_from_pem_encrypted_named`, `test_key_from_pem_bad_base64` |
| C-3 | A key that does not match the certificate | `certs::test_load_refusals_have_their_own_error`, `attacks::test_t9_weak_or_wrong_configuration_refused_by_name` |
| C-4 | Weak keys and SHA-1 signatures | `der::test_parse_certificate_key_sizes`, `test_parse_certificate_sha1_is_weak`, `attacks::test_t9_*` |
| C-5 | Expired, not yet valid, the skew, an explicit time | `certs::test_load_validity_skew_and_explicit_time`, `attacks::test_t18_reload_with_expired_certificate_refused_old_one_kept` |
| C-6 | Chain order, chain length, file sizes | `certs::test_load_chain_order_checked`, `test_load_budgets`, `pem::test_read_file_size_gate` |
| C-7 | Names: from SANs, configured names not covered, no SAN, an unreadable SAN | `certs::test_load_site_names_from_sans`, `test_load_configured_names_coverage`, `der::test_unreadable_name_is_skipped_not_the_certificate` |
| C-8 | Purpose: a client-only certificate as a server's, no EKU | `certs::test_client_purpose_needs_client_auth` |
| C-9 | RSA and ECDSA certificates for one name | `handshake::test_ecdsa_and_rsa_twins_for_one_name_fr19`, `handshake::test_rsa_certificate_handshake` |
| C-10 | OCSP staples: accepted, refused, sent with their own certificate | `extended::test_ocsp_staple_accepted_and_refused`, `test_ocsp_staple_goes_to_its_own_certificate`, `server::test_staple_checks` |
| C-11 | Key file permissions, the buffer sized before the read | `pem::test_read_file_key_permissions`, `test_key_file_buffer_sized_before_the_read` |
| C-12 | Keys in key-vault | `extended::test_key_vault_custody_both_modes` |
| C-13 | No key bytes in `Debug` or `Display` | `complete::test_t8_no_key_bytes_in_debug_or_display`, `certs::test_debug_never_prints_key` |
| C-14 | Load settings given in any order | `hardening::test_load_settings_after_certificate_apply_at_build`, `test_validity_skew_after_certificate_applies_at_build` |

## SNI, host groups, and reload

| # | Group | Covered by |
|---|---|---|
| N-1 | Normalisation: case, trailing dot, IP literals, bad input | `sni::test_normalize_*`, `prop_normalize_idempotent` |
| N-2 | Wildcards: one label only, leading only | `sni::test_pattern_allows_leading_wildcard_only`, `test_san_covers_wildcard_rules` |
| N-3 | SNI picks the certificate; duplicate names refused | `handshake::test_sni_selects_certificate_for_name`, `test_duplicate_name_refused` |
| N-4 | An unknown name: refused with one alert, or served the default certificate | `handshake::test_unknown_name_refused_with_unrecognized_name_t25`, `test_unknown_name_served_the_default_certificate` (0.12), `attacks::test_t25_*` |
| N-5 | Host policies: their own SNI, no SNI, a sibling name, the `Host` check | `hosts::test_*` |
| N-6 | Reload: refused keeps the old configuration, handshakes in progress finish, under load, versions | `extended::test_reload_*`, `test_publish_*`, `extended::test_reload_keeps_handshakes_in_progress_t19` |
| N-7 | A session holds its snapshot only while it handshakes | `hardening::test_established_session_does_not_pin_the_old_snapshot`, `test_session_before_its_handshake_keeps_the_snapshot` |
| N-8 | A `Host` value: ports, IPv6, bad bytes | `hosts::test_host_values_parsed_strictly`; fuzz `host_value` |

## Tickets and resumption

| # | Group | Covered by |
|---|---|---|
| T-1 | Round trip, tampering, random bytes | `tickets::test_seal_open_round_trip_and_overhead`, `tickets::test_tampered_tickets_all_fail_t12`, `test_random_tickets_all_fail_t12`; fuzz `ticket_open` |
| T-2 | Epochs: previous accepted, older refused, the advertised lifetime | `tickets::test_previous_epoch_accepted_older_refused_t11`, `test_ticket_refused_after_its_lifetime_though_key_still_held` |
| T-3 | The ratchet: large jumps, the clock going back, old keys not recomputable | `tickets::test_ratchet_large_jump_reseeds`, `test_clock_backwards_does_not_move_ring_back`, `test_ratchet_old_key_not_recomputable_from_current` |
| T-4 | Hand-off across processes, and wrong or stale exports | `handoff::test_handoff_across_processes_keeps_resumption`, `tickets::test_export_*`, `attacks::test_t24_*`; fuzz `import_sealed` |
| T-5 | Resumption bound to client-auth rules and pins | `attacks::test_t30_*`, `server::test_resumed_client_certificate_checked_for_expiry` |
| T-6 | Modes: off, stateless, TLS 1.2, ephemeral rings, derived seeds | `extended::test_tickets_tls12_stateless_and_off`, `tickets::test_ephemeral_rings_do_not_share`, `tickets::test_derived_two_hosts_share_tickets` |

## Client side

| # | Group | Covered by |
|---|---|---|
| L-1 | Untrusted, expired, self-signed, wrong name, revoked | `attacks::test_t6_*`, `test_server_with_untrusted_ca_refused_t6`, `test_wrong_name_refused_by_client_t6` |
| L-2 | Pins: with and without the chain, wrong key, resumption | `extended::test_pinned_server_identity_with_and_without_chain`, `extended::test_t6b_pinned_certificate_with_wrong_key_refused`, `extended::test_pinned_identity_resumes` |
| L-3 | CRLs need anchors, and the chain with a pin | `hardening::test_client_crls_need_anchors`, `test_client_with_crls_refuses_a_pin_without_the_chain` |
| L-4 | IP literal: no SNI | `handshake::test_ip_literal_identity_no_sni` |
| L-5 | The server's chain over budget | `handshake::test_peer_chain_budget_client_side_t22` |
| L-6 | Downgrade attempts | `attacks::test_t1_downgrade_to_tls12_refused_by_the_client`, `test_t4_groups_rewritten_in_transit_fail_the_handshake` |
| L-7 | STARTTLS: leftovers refused, against a scripted server and a real MTA | `attacks::test_t5_*`, `consumers::test_starttls_*` |
| L-8 | No provider, no anchors | `lib::test_no_provider_every_constructor_refuses` |
| L-9 | Post-quantum against stock rustls both ways; classic fallback; turned off on either side; required and off together; a ring build | `post_quantum::test_*` (0.13) |
| L-10 | Channel binding: against rustls's exporter both ways on every TLS 1.3 suite; HelloRetryRequest, resumption, early data asked for; TLS 1.2, off, before completion, after failure; a reload; a key update and a close; over TCP and QUIC; against Go both ways; fixed vectors; one client random twice; the secret wiped on failure, on a failed completion, and on drop; planted faults | `channel_binding::test_*`, `binding::tests::*`, `quic::test_channel_binding_over_quic*`, `go::test_go_*_channel_binding_matches`, `alloc::test_channel_binding_allocations_per_handshake` (0.14) |

## Concurrency

| # | Group | Covered by |
|---|---|---|
| R-1 | The capacity gate: refuses at the limit, releases on every path | `handshake::test_capacity_gate_refuses_then_releases`, `attacks::test_t13_*`; loom model in `server.rs` |
| R-2 | The snapshot under concurrent readers and publishes | `snapshot::test_old_value_freed_when_last_holder_drops`, `extended::test_server_reader_follows_reloads`; loom model in `snapshot.rs` |
| R-3 | The ticket ring under concurrent rotation | loom model in `tickets.rs` |
| R-4 | `Send` and `Sync` where documented; many threads accepting | `lib::test_thread_safety_nfr13`, `net_io::test_net_io_server_many_connections` |
| R-5 | Reloads and rotations during handshakes hold no extra memory | `leak::test_nfr21_reloads_rotations_and_handshakes_hold_no_heap` |

## QUIC

| # | Group | Covered by |
|---|---|---|
| Q-1 | RFC 9001 appendix A: Initial, Retry, ChaCha20 and key update | `quic::test_a2_*`, `test_a3_*`, `test_a4_*`, `key_update::test_a5_*` |
| Q-2 | CRYPTO data whole and one byte at a time; resumption | `quic::test_handshake_in_memory_reaches_one_rtt`, `test_handshake_with_crypto_data_split_into_single_bytes`, `test_resumption_over_quic` |
| Q-3 | Packet number spaces: the hello outside Initial, a message spanning spaces | `quic::test_client_hello_outside_initial_refused`, `test_handshake_message_spanning_spaces_refused` |
| Q-4 | Refusals at construction: no ALPN, no TLS 1.3, no AES-128-GCM | `quic::test_no_alpn_refused_at_construction`, `test_tls12_only_policy_refused_at_construction`, `test_policy_without_aes_128_gcm_refused_at_construction` |
| Q-5 | Alerts: ALPN mismatch, no ALPN, unknown name, the hook | `quic::test_alpn_mismatch_fails_with_alert_120`, `test_hello_without_alpn_refused_with_alert_120`, `test_unknown_name_refused_with_alert_112`, `test_hello_hook_refuses_without_an_alert` |
| Q-6 | The gates: budgets, capacity, host groups | `quic::test_hello_over_budget_refused`, `test_handshake_budget_applies`, `test_capacity_gate_and_slot_release`, `test_host_policy_selects_its_group_and_scope`; fuzz `quic_step_server`, `quic_step_client` |
