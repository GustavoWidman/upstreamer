# TLS and ACME conformance

What the TLS RFCs (RFC 8446 for TLS 1.3, RFC 5246 for TLS 1.2, RFC 8996, RFC 6066, RFC 7301, RFC 5746, RFC 7627) and their current guidance (RFC 9325, Mozilla's server-side TLS profile) require of upstreamer as a TLS server, what RFC 9113 §9.2 adds for HTTP/2, and what RFC 8555 (ACME), RFC 8737 (TLS-ALPN-01) and RFC 9773 (ARI) require of its ACME client; and what shows it holds.

upstreamer terminates TLS with rustls 0.23 on aws-lc-rs. rustls runs the handshake (`src/tls/mod.rs`: the certificate resolver, the server configs, the ticket keys); after it, upstreamer's own record layer (`src/tls/record.rs`) seals and opens records with the traffic keys rustls hands over, and derives the keys of a TLS 1.3 key update from the connection's traffic secrets itself (`src/tls/schedule.rs`). The kernel TLS module (`src/tls/ktls.rs`) is a stub nothing calls: no connection is offloaded. QUIC uses the same resolver and ticket keys through quinn (`quic_server_config`). The ACME client is `src/acme/`: `order.rs` speaks RFC 8555, `http.rs` is its HTTPS client, `jws.rs` signs, `store.rs` writes the state directory, `mod.rs` keeps each certificate renewed and holds the validation answers the cores give. A requirement rustls meets is listed all the same: it holds for upstreamer only as long as the dependency and upstreamer's configuration of it do.

Status:

- **covered**: upstreamer behaves as required, and the evidence names a test that fails if that breaks.
- **fixed**: upstreamer did not, and the pull request in the evidence makes it so, with a test that fails without the fix.
- **open**: upstreamer does not, and fixing it needs a change outside this repository; the evidence says which.
- **deviation**: upstreamer does otherwise on purpose; the evidence gives the reason.
- **untested**: upstreamer behaves as required by construction, shown in the code cited, and no test drives it at a cost worth paying.
- **not applicable**: the requirement binds a role or a feature upstreamer does not have.

Tests named without a file are in `tests/conformance_tls.rs`, which drives the binary's TLS listener with rustls clients, ClientHellos written by hand, and records sealed with keys taken from a rustls client. `e2e_acme::` names a test of `tests/e2e_acme.rs`, which runs the binary against pebble (with pebble-challtestsrv) or against a scripted CA over HTTPS on loopback. A path names a unit test in that file.

## TLS

### Versions and cipher suites (RFC 8446, RFC 8996, RFC 9325 §3.1, §4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 8996 §2, §3: implementations "MUST NOT negotiate TLS version 1.0" or 1.1, and "Any party receiving a Hello message with the protocol version set to {03,01}" (or {03,02}) "MUST respond with a "protocol_version" alert"; RFC 9325 §3.1.1, the same of SSL 3.0 | MUST | covered | `versions_before_tls_1_2_are_refused_with_protocol_version` |
| RFC 9325 §3.1.1 "Implementations MUST support TLS 1.2" and "SHOULD support TLS 1.3 and, if implemented, MUST prefer to negotiate TLS 1.3 over earlier versions" | MUST, SHOULD | covered | `tls_1_3_is_preferred_and_tls_1_2_carries_the_downgrade_sentinel`, `every_offered_suite_negotiates_and_serves` |
| RFC 8446 §4.1.3 "TLS 1.3 servers which negotiate TLS 1.2 or below in response to a ClientHello MUST set the last 8 bytes of their Random value" to DOWNGRD\x01 | MUST | covered | `tls_1_3_is_preferred_and_tls_1_2_carries_the_downgrade_sentinel` |
| RFC 8446 §9.1 "MUST implement the TLS_AES_128_GCM_SHA256 cipher suite and SHOULD implement the TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256 cipher suites" | MUST, SHOULD | covered | `every_offered_suite_negotiates_and_serves` |
| RFC 8446 §9.1 signatures: rsa_pss_rsae_sha256 for CertificateVerify, ecdsa_secp256r1_sha256 | MUST | covered | TLS 1.3 and TLS 1.2 handshakes with an RSA and a P-256 certificate: `every_offered_suite_negotiates_and_serves` |
| RFC 8446 §9.1 "MUST support key exchange with secp256r1 (NIST P-256) and SHOULD support key exchange with X25519"; RFC 9325 §4.2.1 both curves | MUST, SHOULD | covered | `ecdhe_rsa_aes_128_gcm_on_p256_serves_http2_and_every_curve_negotiates` |
| RFC 9325 §4.1 "MUST NOT negotiate the cipher suites with NULL encryption", "MUST NOT negotiate RC4 cipher suites", "MUST NOT negotiate cipher suites offering less than 112 bits of security"; 3DES | MUST | covered | `suites_without_aead_or_forward_secrecy_are_refused` (handshake_failure) |
| RFC 9325 §4.1 "SHOULD NOT negotiate cipher suites based on RSA key transport", nor on finite-field or static DH; "MUST support and prefer to negotiate cipher suites offering forward secrecy"; §4.2 CBC suites SHOULD NOT be used | MUST, SHOULD | covered | the server offers ECDHE with AES-GCM or ChaCha20-Poly1305 only (`SERVER_CIPHER_SUITES`): `suites_without_aead_or_forward_secrecy_are_refused` |
| RFC 9325 §4.2.1 "Servers MUST prefer TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 over weaker cipher suites whenever it is proposed" | MUST | covered | no weaker suite is ever negotiated: `suites_without_aead_or_forward_secrecy_are_refused` |
| RFC 9325 §4.2.1 when clients offer stronger suites, "the server SHOULD prefer the stronger cipher suite unless there are compelling reasons (e.g., seriously degraded performance)" | SHOULD | deviation | the server's order puts AES-128-GCM before ChaCha20-Poly1305 and AES-256-GCM whatever the client's order. The SHA-384 key schedule of AES-256-GCM-SHA384 is scalar code on CPUs without SHA-512 instructions (AMD Zen): 6,078 against 7,000 handshakes/s on the fleet profile (5ab63ce). `the_server_prefers_aes_128_gcm_over_the_clients_order` |
| Mozilla server-side TLS, intermediate: TLS 1.2 and 1.3, ECDHE with AES-GCM and ChaCha20-Poly1305, X25519, P-256, P-384 | practice | covered | the rows above. A handshake uses X25519MLKEM768 where the client has it, else the curve the client lists first, whose key share it has sent: `src/tls/mod.rs::the_clients_first_group_is_taken_without_a_retry`. Mozilla also lists three DHE-RSA suites for clients without ECDHE: rustls has no finite-field DH, and RFC 9325 §4.1 advises against it. |
| RFC 9325 §3.2 "Web servers SHOULD use HSTS" | SHOULD | covered | a TLS site whose plain HTTP is redirected sends `Strict-Transport-Security: max-age=31536000` on every response over TLS unless its `tls.hsts` says otherwise; a TLS site that also serves its names over plain HTTP sends none unless it sets `tls.hsts`. The rows and their tests are in [hsts.md](hsts.md). |
| RFC 9325 §4.4: a sender approaching the confidentiality limit "SHOULD initiate a new handshake (in TLS 1.3, this can be achieved by sending a KeyUpdate message"; RFC 8446 §5.5 | SHOULD | covered | the record layer sends a KeyUpdate before the record that would reach the suite's limit, and ends a TLS 1.2 connection a record short of it: `src/tls/record.rs::a_key_update_precedes_the_record_that_would_reach_the_sealing_limit` (the limit is 2^24.5 records, out of reach of a test through a socket) |
| RFC 9325 §4.1 RSA server certificates of at least 2048 bits; §4.2.1 SHA-256 signatures | MUST | not applicable | the operator's certificate files; certificates issued in process are P-256. |

### Server names (RFC 6066 §3, RFC 8446 §9.2, RFC 9325 §3.7)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9325 §3.7, RFC 9113 §9.2 "The TLS implementation MUST support the Server Name Indication (SNI)"; RFC 6066 §3 a server may choose its certificate by the name | MUST | covered | several certificates, one per name, the exact name before a wildcard of one label: `the_certificate_is_chosen_by_name_exact_before_wildcard` |
| RFC 6066 §3 "If the server understood the ClientHello extension but does not recognize the server name, the server SHOULD" abort "by sending a fatal-level unrecognized_name(112) alert or continue the handshake"; RFC 9325 §3.7 "SHOULD NOT continue the handshake and instead SHOULD fail with a fatal-level unrecognized_name(112) alert" | SHOULD | fixed | [#72](https://github.com/GustavoWidman/upstreamer/pull/72): a name no site has was refused with access_denied, rustls's answer to a resolver that finds nothing. `an_unknown_name_draws_unrecognized_name_and_no_name_missing_extension` |
| RFC 8446 §9.2 "Servers MAY require clients to send a valid "server_name" extension. Servers requiring this extension SHOULD respond to a ClientHello lacking a "server_name" extension by terminating the connection with a "missing_extension" alert." | MAY, SHOULD | fixed | [#72](https://github.com/GustavoWidman/upstreamer/pull/72): every certificate is chosen by name, so a hello without one is refused, with access_denied before the fix. Same test. |
| RFC 6066 §3 "Literal IPv4 and IPv6 addresses are not permitted in "HostName"." | n/a | covered | a hello that names an address is answered as one that names nothing: `an_address_as_the_name_is_refused_like_no_name`, and missing_extension since [#72](https://github.com/GustavoWidman/upstreamer/pull/72) |
| Over QUIC, the same two alerts | SHOULD | open | quinn drives rustls for QUIC, and rustls closes with access_denied (0x131). Choosing the alert needs a resolver API in rustls that returns a reason, or quinn passing upstreamer the failed hello. |
| RFC 6066 §3, RFC 4343: names compare without regard to case; a trailing dot (not allowed in HostName, sent by some clients) | n/a | covered | `a_name_matches_whatever_its_case_and_a_trailing_dot` |
| RFC 6066 §3 the server that used the name "SHALL include an extension of type "server_name" in the (extended) server hello. The "extension_data" field of this extension SHALL be empty." | MUST | covered | `a_name_matches_whatever_its_case_and_a_trailing_dot` |
| RFC 6066 §3 "When resuming a session, the server MUST NOT include a server_name extension in the server hello." | MUST | covered | `sessions_resume_only_for_the_name_they_were_made_for` (TLS 1.2) |
| RFC 6066 §3 "A server that implements this extension MUST NOT accept the request to resume the session if the server_name extension contains a different name." | MUST | covered | one ticket key serves every site, and rustls compares the names: a ticket from `a.test` offered for `x.wild.test` gets a full handshake. `sessions_resume_only_for_the_name_they_were_made_for` |

### Application protocols (RFC 7301, RFC 9325 §3.8, RFC 8737)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9325 §3.8 implementations "MUST support" ALPN; RFC 7301 §3.2 "the server SHOULD select the most highly preferred protocol that it supports and that is also advertised by the client" | MUST, SHOULD | covered | every TCP listener offers h2, then http/1.1; without ALPN the connection is HTTP/1.1. There is no per-listener choice of protocols. `alpn_prefers_h2_and_refuses_a_client_with_no_protocol_in_common` |
| RFC 7301 §3.2 "In the event that the server supports no protocols that the client advertises, then the server SHALL respond with a fatal "no_application_protocol" alert."; RFC 9325 §3.8 | MUST | covered | `alpn_prefers_h2_and_refuses_a_client_with_no_protocol_in_common` (spdy/3, h3 over TCP, acme-tls/1 without in-process ACME) |
| RFC 8737 §4 "The "acme-tls/1" protocol MUST only be used for validating ACME tls-alpn-01 challenges"; §5: a server does not agree to it "without actually understanding it" | MUST | fixed | [#73](https://github.com/GustavoWidman/upstreamer/pull/73): with in-process ACME, a hello that rustls answers with acme-tls/1 but that is no pending validation completed with the site's own certificate. It gets the validation certificate or no_application_protocol. `e2e_acme::acme_tls_1_is_negotiated_only_for_a_pending_validation` |

### Resumption and early data (RFC 8446 §2.2, §4.2.10, §4.6.1, RFC 5077, RFC 9325 §3.4, RFC 8470)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 8446 §2.2, §4.6.1, RFC 5077: sessions resume from tickets | MAY | covered | stateless tickets sealed with AES-256-GCM under keys every core shares, so a ticket from one core resumes on another: `sessions_resume_only_for_the_name_they_were_made_for` (TLS 1.3 and 1.2), `src/tls/mod.rs::ticket_from_one_core_resumes_on_another`; across a handover to a new process: `e2e_upgrade::a_tls_session_of_the_old_process_resumes_on_the_new_one` |
| RFC 8446 §4.6.1 "Servers MUST NOT use any value greater than 604800 seconds (7 days)" as ticket_lifetime | MUST | covered | 43,200 s: `a_tls_1_3_ticket_lives_twelve_hours_and_allows_no_early_data` |
| RFC 9325 §3.4 "A strong cipher MUST be used when encrypting the ticket"; "the resumption information MUST be authenticated and encrypted" | MUST | covered | AES-256-GCM with the key id as additional data: `src/tls/mod.rs::tickets_round_trip_and_reject_tampering` |
| RFC 9325 §3.4 "Ticket-encryption keys MUST be changed regularly"; "Old ticket-encryption keys MUST be destroyed at the end of the validity period"; ticket validity "MUST be limited to a reasonable duration (e.g., half as long as ticket-encryption key validity)" | MUST | untested | a key seals for 12 h and opens for 24 h, then is dropped; tickets live 12 h. The key set rotates as required: `src/tls/mod.rs::ticket_survives_one_rotation_but_not_two`. The 12 h timer that rotates it is `TICKET_ROTATION` in `src/runtime/control.rs`, with no test: a test would wait 12 h or need a clock the control loop does not take. |
| RFC 9325 §3.4 "server implementations SHOULD select the "psk_dhe_ke" PSK key exchange mode" | SHOULD | covered | rustls resumes TLS 1.3 with psk_dhe_ke only, a new ECDHE exchange each time: `sessions_resume_only_for_the_name_they_were_made_for` |
| RFC 9325 §3.4 "a TLS 1.2 server SHOULD NOT resume sessions that are too old, e.g., sessions that have been open longer than two ticket-encryption key rotation periods" | SHOULD | open | rustls gives a resumed TLS 1.2 session a new ticket that carries the same master secret with a new issue time, so a client that resumes within every 24 h keeps one master secret indefinitely. Bounding it needs rustls to keep the first issue time in a reissued ticket, or to issue none on a resumption. |
| RFC 8446 §4.2.10, §8; RFC 8470: no 0-RTT data is accepted, so none can be replayed | n/a | covered | `max_early_data_size` is 0 and tickets are stateless: no ticket carries the early_data extension. `a_tls_1_3_ticket_lives_twelve_hours_and_allows_no_early_data` (TCP), `conformance_h3::a_resumed_connection_sends_no_early_data` (QUIC, docs/conformance/http3.md) |

### The record layer and alerts (RFC 8446 §4.6.3, §5, §6; RFC 5246 §6, §7.2)

upstreamer's own code opens and seals every record after the handshake, so the requirements on the record layer bind it directly.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 8446 §4.6.3 "If the request_update field is set to "update_requested", then the receiver MUST send a KeyUpdate of its own with request_update set to "update_not_requested" prior to sending its next Application Data record." | MUST | covered | `a_key_update_is_answered_and_both_directions_move_to_new_keys`, `src/tls/transport_tests.rs::client_key_update_rotates_both_directions` |
| RFC 8446 §7.2 "application_traffic_secret_N+1 = HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", Hash.length)", and §7.3 the key and IV each secret gives | MUST | covered | `src/tls/record.rs::the_key_schedule_agrees_with_rustls_across_key_updates_in_both_directions` (every TLS 1.3 suite, against rustls's own derivation), `src/tls/record.rs::a_rustls_client_and_the_session_follow_each_others_key_updates`, `src/tls/schedule.rs::a_traffic_secret_gives_the_key_and_iv_of_rfc_8448` |
| RFC 8446 §5.2 "If the decryption fails, the receiver MUST terminate the connection with a "bad_record_mac" alert."; RFC 5246 §6.2.3 | MUST | covered | `malformed_records_end_the_connection_with_the_alert_the_rfc_names` (TLS 1.3 and 1.2) |
| RFC 8446 §5.2 a record whose length exceeds 2^14 + 256, and §5.4 an inner plaintext over 2^14 + 1 bytes: "MUST terminate the connection with a "record_overflow" alert"; RFC 5246 §6.2.3 | MUST | covered | same test: content of 2^14 + 1 bytes, padding past the limit, a header of 65,535 bytes |
| RFC 8446 §5.4 "If a receiving implementation does not find a non-zero octet in the cleartext, it MUST terminate the connection with an "unexpected_message" alert." | MUST | covered | same test |
| RFC 8446 §5 "If a TLS implementation receives an unexpected record type, it MUST terminate the connection with an "unexpected_message" alert"; a change_cipher_spec after the handshake is one | MUST | covered | same test (an unknown type on TLS 1.3 and 1.2, change_cipher_spec on TLS 1.3) |
| RFC 8446 §6.1 "Each party MUST send a "close_notify" alert before closing its write side of the connection"; RFC 9112 §9.8 | MUST | covered | `conformance_h1::a_tls_connection_ends_with_a_closure_alert`; the closure alert ends the stream in `a_tls_1_3_ticket_lives_twelve_hours_and_allows_no_early_data` |
| RFC 8446 §6.2 "Upon transmission or receipt of a fatal alert message, both parties MUST immediately close the connection." | MUST | covered | each case of `malformed_records_end_the_connection_with_the_alert_the_rfc_names` reads the alert and then the end of the stream |
| The handshake a client never finishes | practice | covered | bounded by `timeouts.header`: `lifecycle::a_tls_handshake_is_bounded_by_the_header_timeout`, `src/tls/transport_tests.rs::handshake_timeout_closes_a_silent_client` |

### TLS 1.2 features (RFC 5746, RFC 7627, RFC 9325 §3.3, §3.5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 5746 §3.6 a server that receives the SCSV or the extension includes an empty "renegotiation_info" in its ServerHello; RFC 9325 §3.5 "MUST implement the renegotiation_info extension" | MUST | covered | `tls_1_2_acknowledges_secure_renegotiation_and_the_extended_master_secret` |
| RFC 9325 §3.5 "TLS 1.2 implementations MUST support the extended_master_secret extension" (RFC 7627) | MUST | covered | same test |
| RFC 5746 §4.4 "It is RECOMMENDED that servers not permit legacy renegotiation"; RFC 9113 §9.2.1 "A deployment of HTTP/2 over TLS 1.2 MUST disable renegotiation. An endpoint MUST treat a TLS renegotiation as a connection error" | MUST | covered | a ClientHello after the handshake draws a fatal unexpected_message and the close: `a_renegotiation_is_refused_with_a_fatal_alert` |
| RFC 9113 §5.4.1 an endpoint that meets a connection error "SHOULD first send a GOAWAY frame" | SHOULD | deviation | the record layer refuses the renegotiation before HTTP/2 reads a frame, with a fatal alert after which nothing more may be sent (RFC 8446 §6.2). |
| RFC 9325 §3.3 "SHOULD NOT support TLS-level compression"; RFC 9113 §9.2.1 "A deployment of HTTP/2 over TLS 1.2 MUST disable compression." | MUST | covered | `compression_is_never_negotiated` |

### HTTP/2 over TLS (RFC 9113 §9.2)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §9.2 "Implementations of HTTP/2 MUST use TLS version 1.2 or higher for HTTP/2 over TLS." | MUST | covered | no version below TLS 1.2 is negotiated: `versions_before_tls_1_2_are_refused_with_protocol_version` |
| §9.2.2 "A deployment of HTTP/2 over TLS 1.2 SHOULD NOT use any of the prohibited cipher suites listed in Appendix A." | SHOULD | covered | none is offered: `suites_without_aead_or_forward_secrecy_are_refused` |
| §9.2.2 "deployments of HTTP/2 that use TLS 1.2 MUST support TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 with the P-256 elliptic curve"; "Implementations MUST NOT generate" INADEQUATE_SECURITY "in reaction to the negotiation of a cipher suite that is not prohibited" | MUST | covered | an HTTP/2 request over that suite and curve gets its 200, and no GOAWAY: `ecdhe_rsa_aes_128_gcm_on_p256_serves_http2_and_every_curve_negotiates`. The suite needs an RSA certificate: one issued in process is P-256, served with the ECDSA counterpart. |
| §9.2.1 "Implementations MUST support ephemeral key exchange sizes of at least 2048 bits" for DHE "and 224 bits" for ECDHE | MUST | covered | ECDHE on X25519, P-256 and P-384, no DHE: `ecdhe_rsa_aes_128_gcm_on_p256_serves_http2_and_every_curve_negotiates` |
| §9.2.3 "HTTP/2 servers MUST NOT send post-handshake TLS 1.3 CertificateRequest messages." | MUST | covered | the server asks no client for a certificate (`with_no_client_auth`); its TLS 1.2 flight has no CertificateRequest: `tls_1_3_is_preferred_and_tls_1_2_carries_the_downgrade_sentinel`. rustls implements no post-handshake authentication. |

### Other features

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 6066 §8 OCSP stapling (status_request) | MAY | not applicable | upstreamer staples nothing, and requests no must-staple (RFC 7633) in the certificates it orders. Let's Encrypt, the default CA, ended its OCSP service in 2025. |
| Kernel TLS offload | n/a | not applicable | `src/tls/ktls.rs` is a stub that nothing calls: every connection stays on the userspace record layer above. |
| Certificate files that are missing or broken at a load | practice | covered | a name keeps its last good pair, else gets a self-signed certificate for itself only: `lifecycle::certificates_rotate_on_reload_and_a_broken_pair_keeps_the_last_good_one`, `src/tls/mod.rs::missing_pair_serves_self_signed_for_its_name_only` |

## ACME client (RFC 8555)

The client runs on the control thread, one task per certificate. Validation answers live in `Challenges`, which the cores read on a request for `/.well-known/acme-challenge/` and on a hello that offers acme-tls/1.

### Requests (§6.1 to §6.4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6.1 ACME runs over HTTPS | MUST | covered | a directory URL that is not https is a configuration error: `src/acme/http.rs::urls_are_https_with_a_host`, `src/acme/tests.rs::what_in_process_acme_cannot_issue_is_an_error`; the CA's certificate is verified against the system roots, which the e2e tests replace by the scripted CA's (`SSL_CERT_FILE`) |
| §6.1 "ACME clients MUST send a User-Agent header field" | MUST | covered | `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks` |
| §6.1 "ACME clients SHOULD send an Accept-Language header field" | SHOULD | fixed | [#75](https://github.com/GustavoWidman/upstreamer/pull/75): none was sent. `e2e_acme::every_request_to_the_ca_carries_accept_language` |
| §6.2 requests "MUST encapsulate their payload in a JSON Web Signature"; Content-Type application/jose+json; the "alg" MUST NOT be "none" or a MAC; "jwk" in newAccount only, "kid" in every other request | MUST | covered | ES256 over P-256, flattened JSON: `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks`; pebble verifies every signature in `e2e_acme::http01_and_tls_alpn01_issue_and_the_state_directory_survives_a_restart` |
| §6.3 a fetch "MUST send a POST request with a JWS body" whose payload "MUST be present and set to the empty string" | MUST | covered | `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks` |
| §6.4 "the client MUST set the "url" header parameter to the exact string provided by the server" | MUST | covered | same test |

### Nonces (§6.5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6.5 "Every JWS sent by an ACME client MUST include, in its protected header, the "nonce" header parameter"; each nonce once | MUST | covered | every nonce sent is one the CA gave, never twice: `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks` |
| §6.5 on badNonce "a client SHOULD retry the request using the new nonce"; "when retrying in response to a "badNonce" error, the client MUST use the nonce provided in the error response" | MUST, SHOULD | covered | `e2e_acme::a_bad_nonce_is_retried_with_the_refusals_nonce_and_an_invalid_one_is_ignored`; pebble rejects a tenth of nonces in the pebble tests |
| §6.5.1 "Clients MUST ignore invalid Replay-Nonce values." | MUST | covered | `e2e_acme::a_bad_nonce_is_retried_with_the_refusals_nonce_and_an_invalid_one_is_ignored` |

### Errors and rate limits (§6.6, §6.7, §7.4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6.6 a rateLimited error with a Retry-After "indicating when the current request may succeed again" | n/a | covered | the next order waits as long as the CA asks (up to a day), longer than the client's own backoff: `e2e_acme::a_rate_limited_order_is_retried_when_the_ca_says`; `src/acme/tests.rs::retries_back_off_from_a_minute_to_six_hours_or_as_the_ca_asks` |
| §6.6, §7.4: Retry-After as an HTTP-date (RFC 9110 §10.2.3) | n/a | fixed | [#76](https://github.com/GustavoWidman/upstreamer/pull/76): only the seconds form was read, so a date counted as none. `e2e_acme::a_retry_after_given_as_a_date_is_followed` |
| §7.4 an order "processing": "Send a POST-as-GET request after the time given in the Retry-After header field of the response" | n/a | fixed | round 1 (7df62f9) made polls follow Retry-After after finalize; [#76](https://github.com/GustavoWidman/upstreamer/pull/76) removes the ten-second cap on the wait. `e2e_acme::an_order_is_fetched_again_no_sooner_than_a_long_retry_after`, `e2e_acme::an_order_the_ca_is_still_issuing_is_fetched_again_only_when_the_ca_said` |
| §6.7 errors are problem documents (RFC 7807) | n/a | covered | the type and detail are logged with each failed order: `e2e_acme::a_rate_limited_order_is_retried_when_the_ca_says` |

### Account (§7.3, §11.1)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §7.3 the account URL from the Location of newAccount is the "kid" of later requests | MUST | covered | `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks` |
| §7.3 "Clients MUST NOT provide a "mailto" URL in the "contact" field that contains "hfields" or more than one "addr-spec"" | MUST | covered | two addresses, or one in angle brackets, are a configuration error (`src/acme/tests.rs::what_in_process_acme_cannot_issue_is_an_error`), and `is_email` refuses `?`, which starts hfields, the same way; the contact sent is one mailto URI: `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks` |
| §7.3 "Clients SHOULD NOT automatically agree to terms by default. Rather, they SHOULD require some user interaction for agreement to terms." | SHOULD | deviation | newAccount sends termsOfServiceAgreed: true. Configuring `tls.acme` with an address is the operator's agreement: an explicit flag would break every existing configuration for no change in who agrees. |
| §11.1 "Clients MUST generate a fresh account key for every account creation"; "the public key of an account key pair MUST NOT be included in a certificate"; clients "MUST verify that a CSR submitted in a finalize request does not contain a public key for any known account key pair" | MUST | covered | one account per CA and address, its key made when none exists and kept mode 0600 (`src/acme/tests.rs::the_account_key_is_made_once_and_kept_private`); each order makes a new certificate key, never the account's: `e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks` |
| §7.3.5 key rollover, §7.3.6 deactivation, §7.6 revocation | MAY | not applicable | not implemented: the client never changes its account key, deactivates, or revokes. |

### Orders and authorizations (§7.1, §7.4, §7.5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §7.4 the order names the identifiers; "Clients SHOULD check the "status" field of an order" | SHOULD | covered | dns identifiers for the site's names (`e2e_acme::requests_are_signed_and_sent_as_rfc_8555_asks`); pending, ready, processing, valid and invalid each lead where §7.4 says: `e2e_acme::an_http01_token_is_answered_while_its_validation_runs_and_withdrawn_after`, `e2e_acme::an_order_the_ca_is_still_issuing_is_fetched_again_only_when_the_ca_said`, and an authorization pebble cannot validate leaves the site self-signed in `e2e_acme::http01_and_tls_alpn01_issue_and_the_state_directory_survives_a_restart` |
| §7.4 the CSR names the identifiers; a new key per certificate | MUST | covered | pebble issues only for a CSR that matches the order; the issued leaf must name every name and match the key made for it (`src/acme/order.rs::an_issued_chain_must_name_every_host_and_match_the_requested_key`) |
| §7.5.1 "Clients SHOULD NOT respond to challenges until they believe that the server's queries will succeed" | SHOULD | covered | the answer is published before the challenge is answered; pebble validates at once (`PEBBLE_VA_NOSLEEP`) in `e2e_acme::http01_and_tls_alpn01_issue_and_the_state_directory_survives_a_restart` |
| §7.5.1 "the client SHOULD NOT begin polling until it has seen the validation request from the server" | SHOULD | fixed | [#77](https://github.com/GustavoWidman/upstreamer/pull/77): the authorization was fetched as soon as the challenge was answered. `e2e_acme::the_authorization_is_polled_only_once_the_ca_has_asked_for_the_token` |

### Certificate download (§7.4.2, §9.1, §11.4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §7.4.2 the certificate is a POST-as-GET of its URL, application/pem-certificate-chain by default | n/a | covered | served as downloaded, leaf then issuer, without a restart: `e2e_acme::the_downloaded_chain_is_served_whole_and_the_keys_kept_private` |
| §7.4.2 alternate chains in Link relation "alternate" | MAY | not applicable | the client takes the default chain. |
| §11.4 "If anything other than a certificate is found (i.e., if the string "-----BEGIN" is ever followed by anything other than "CERTIFICATE"), then the client MUST reject the file as invalid." | MUST | fixed | [#74](https://github.com/GustavoWidman/upstreamer/pull/74): the chain was read with an iterator that skips other PEM blocks, so a chain with a private key appended was written and served. `e2e_acme::a_chain_with_anything_but_certificates_is_rejected` |

### Validation (§8.1, §8.3; RFC 8737)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §8.1 the key authorization is the token, a dot, and the base64url SHA-256 thumbprint of the account's JWK (RFC 7638) | MUST | covered | the scripted CA computes it from the JWK it saw and compares: `e2e_acme::an_http01_token_is_answered_while_its_validation_runs_and_withdrawn_after`; pebble checks it in both pebble tests |
| §8.3 the resource at "/.well-known/acme-challenge/" followed by the token; "The value of the resource MUST be the ASCII representation of the key authorization." | MUST | covered | answered on the http listeners, for any host, as application/octet-stream: same test; on a site without the redirect: `src/acme/tests.rs::http01_tokens_reach_a_site_without_the_redirect_on_the_http_addresses`; any other token draws 404: `e2e_acme::before_issuance_a_site_serves_a_self_signed_certificate_and_the_redirect` |
| §8.3 "The client SHOULD de-provision the resource provisioned for this challenge once the challenge is complete" | SHOULD | covered | `e2e_acme::an_http01_token_is_answered_while_its_validation_runs_and_withdrawn_after`, `src/acme/tests.rs::answers_exist_only_while_their_validation_runs`; an answer survives a reload: `src/runtime/control.rs::a_reload_answers_the_validations_of_orders_under_way` |
| RFC 8737 §3 the certificate "MUST contain an acmeIdentifier extension and a subjectAlternativeName extension"; the SAN "MUST contain a single dNSName entry where the value is the domain name being validated"; the extension "MUST contain the SHA-256 digest" of the key authorization and "MUST be critical" | MUST | covered | `e2e_acme::a_tls_alpn01_validation_gets_its_certificate_and_ends_with_the_handshake`; pebble checks the same in both pebble tests |
| RFC 8737 §3 the certificate "MUST be provisioned such that it is returned during a TLS handshake where the "acme-tls/1" application-layer protocol has been negotiated and a Server Name Indication (SNI) extension ... containing the domain name being validated" | MUST | covered | same tests; `src/acme/tests.rs::only_an_acme_tls_1_handshake_for_a_pending_name_gets_the_validation_certificate` |
| RFC 8737 §4 "Once the handshake is completed, the client MUST NOT exchange any further data with the server and MUST immediately close the connection." | MUST | covered | `e2e_acme::a_tls_alpn01_validation_gets_its_certificate_and_ends_with_the_handshake` |

### Renewal, state and failures

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| Renewal before expiry | practice | covered | two thirds into the certificate's life, less a random part of a thirtieth: `e2e_acme::a_certificate_is_renewed_two_thirds_into_its_life`, `src/acme/tests.rs::a_certificate_is_due_when_missing_for_other_names_or_two_thirds_through_its_life`, `src/acme/tests.rs::renewal_jitter_is_uniform_in_the_unit_interval` |
| RFC 9773 (ARI): renewal windows a CA suggests | optional | deviation | not implemented: a CA's request to renew early (a revocation event) waits for the two-thirds point. ARI is optional for clients; it is the follow-up for CAs that revoke in bulk. |
| State files are written whole and read back safely | practice | covered | each file is written under a temporary name, synced, and renamed into place, mode 0600 in 0700 directories: `src/acme/store.rs::files_are_private_and_replaced_whole`, `e2e_acme::the_downloaded_chain_is_served_whole_and_the_keys_kept_private`; a pair that does not load is ordered again: `src/acme/tests.rs::a_certificate_is_due_when_missing_for_other_names_or_two_thirds_through_its_life` |
| A key and its chain change together | practice | fixed | [#78](https://github.com/GustavoWidman/upstreamer/pull/78): the key was renamed into place before the chain was written, so a chain that could not be written (a full disk) left a pair that does not load, and a restart served a self-signed certificate. Both are now written before either is renamed; only a crash between the two renames can part them. `e2e_acme::a_renewal_that_cannot_write_its_chain_leaves_the_pair_on_disk_whole` |
| What a failure does to the certificate served | practice | covered | a failed order or renewal keeps the certificate the site has, and is retried with backoff: `e2e_acme::http01_and_tls_alpn01_issue_and_the_state_directory_survives_a_restart` (a name pebble cannot validate keeps its self-signed certificate), `e2e_acme::a_chain_with_anything_but_certificates_is_rejected` |
| The state directory across a restart | practice | covered | `e2e_acme::http01_and_tls_alpn01_issue_and_the_state_directory_survives_a_restart` |
