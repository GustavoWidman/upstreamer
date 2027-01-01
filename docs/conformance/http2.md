# HTTP/2 conformance

This page lists what RFC 9113 (HTTP/2), RFC 7541 (HPACK), RFC 8441 (extended CONNECT) and RFC 9218 (priorities) require of upstreamer as an HTTP/2 server, how it holds against the attacks on HTTP/2 servers, and what shows it.

upstreamer serves HTTP/2 with its own implementation, `src/proto/h2/`. `frame.rs` and `hpack.rs` read and write the wire formats, `engine.rs` holds the protocol's state and limits without IO, and `mod.rs` drives a connection on one task of its core, running the work of each stream there. HTTP/2 is served over TLS only, chosen by ALPN (`server_config` in `src/tls/mod.rs` offers `h2` and `http/1.1`). Requests go on to origins over HTTP/1.1, or over HTTP/2 for a proxy step with `http2`: [As a client](#as-a-client).

The engine (`engine.rs`) holds a client to these limits:

- **The frame budget.** Frames that cost the proxy more than they carry are paid from a budget of 1,000, refilled at 33 a second: PING, SETTINGS, PRIORITY, CONTINUATION, DATA without data on a stream in progress, frames of unknown type, a reset of a stream still being answered, and every stream error the proxy answers (a refused stream included). A connection that overdraws it ends with ENHANCE_YOUR_CALM.
- **Field blocks.** On the wire a block takes at most 64 KiB across HEADERS and CONTINUATION, and a longer one is a connection error. Decoded, it takes at most 64 KiB, counted as RFC 9113 §6.5.2 counts SETTINGS_MAX_HEADER_LIST_SIZE, and `limits.maxHeaderFields` fields. One past either is answered 431. A block left unfinished ends the connection at `timeouts.header`.
- **Request bodies.** The windows it advertises are 1 MiB per stream and 4 MiB per connection, given back only as the work reads them.
- **Output.** At 64 KiB of unwritten output the driver stops reading the client's frames. A connection whose client takes nothing for `timeouts.keepAlive` is closed, and a stream that waits that long for window is reset.
- **Streams.** `limits.maxStreams` in progress (250 unless configured, at most 4,096), advertised as SETTINGS_MAX_CONCURRENT_STREAMS.

Status:

- **covered**: upstreamer behaves as required, and the evidence names a test that fails if that breaks.
- **deviation**: upstreamer does otherwise on purpose; the evidence gives the reason.
- **untested**: upstreamer behaves as required by construction, shown in the code cited, and no test here drives it.
- **not applicable**: the requirement binds a role or a feature upstreamer does not have.

Level is the requirement's keyword, or **defense** for an attack no RFC names.

Tests named without a file are in `tests/conformance_h2.rs`. They drive the binary over TLS with a client that writes any frame a test builds. Each one that sends an attack also checks that another connection to the same core is served meanwhile. On Linux, where `/proc` shows them, it checks that the proxy's memory grew by at most 16 MiB and its CPU time by at most a second. `lib::proto::h2::tests::` names a test of the engine through its harness (`src/proto/h2/harness.rs`), which feeds it a client's bytes and reads back what it writes. `h2spec:` names a case of h2spec 2.6.0 by its section and number. `tests/h2spec.rs` runs every case against the binary, on a route the proxy answers and on a proxied route, and CI requires it.

## RFC 9113: HTTP/2

### Starting HTTP/2 (§3)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §3.2 "The "h2c" protocol identifier MUST NOT be ... selected by a server" in TLS | MUST | covered | ALPN offers `h2` and `http/1.1`: a client offering `h2c` alone fails its handshake. `h2c_is_not_negotiated_over_tls` |
| §3.3 "HTTP/2 connections over TLS MUST use protocol negotiation in TLS" | MUST | covered | the protocol is the one ALPN chose (`handshake`, `src/runtime/mod.rs`). Every client here offers `h2` and checks it was chosen; `e2e_h2::heimdall_answers_the_same_over_h2_as_over_h1` also speaks HTTP/1.1 on the same listener. |
| §3.3 a client with prior knowledge sends the preface over cleartext TCP | none | not applicable | HTTP/2 is not served over cleartext. The preface reads as an HTTP/1.1 request line of version 2.0 and gets 505: `the_preface_on_a_cleartext_listener_is_answered_505` |
| §3.1 the "h2c" upgrade token "is deprecated" | defense | covered | an HTTP/1.1 request asking to upgrade to h2c goes on without its Upgrade, as an ordinary one, also when it names a draft (`h2c-14`) or a version (`h2c/2`). An origin that switched would hand the client a tunnel on which its HTTP/2 requests bypass the routes ("h2c smuggling"). `conformance_proxy::an_upgrade_to_h2c_is_not_forwarded` |
| §3.4 the server preface is a SETTINGS frame that "MUST be the first frame the server sends"; the client's "MUST be acknowledged" | MUST | covered | h2spec: http2/3.5/1, http2/6.5.3/2. `lib::proto::h2::tests::the_server_speaks_first_and_acknowledges_the_clients_settings` |
| §3.4 "MUST treat an invalid connection preface as a connection error ... of type PROTOCOL_ERROR" | MUST | covered | h2spec: http2/3.5/2 |

### Frames and field blocks (§4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1 "Implementations MUST ignore and discard frames of unknown types"; unused flags and the reserved bit "MUST be ignored" | MUST | covered | h2spec: http2/4.1/1 to http2/4.1/3, http2/5.5/1. Unknown frames are paid from the budget: `floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget` |
| §4.1 frames larger than 2^14 "MUST NOT be sent unless the receiver has set a larger value" | MUST | covered | frames sent are at most 16,384 octets whatever the client allows (`MAX_FRAME`, `frame.rs`). `lib::proto::h2::tests::a_response_head_larger_than_a_frame_continues`; `e2e_h2::one_mebibyte_bodies_cross_both_ways_under_flow_control` (the `h2` client refuses larger frames) |
| §4.2 "MUST be capable of receiving ... frames up to 2^14 octets"; FRAME_SIZE_ERROR past SETTINGS_MAX_FRAME_SIZE, a connection error for frames that carry a field block | MUST | covered | h2spec: http2/4.2/1 to http2/4.2/3. The size is checked on the frame header, before the frame is held. |
| §4.3 "Field blocks MUST be transmitted as a contiguous sequence of frames"; another frame in between is a PROTOCOL_ERROR | MUST | covered | h2spec: http2/4.3/2, http2/4.3/3, http2/5.5/2, http2/6.2/1, http2/6.2/2, http2/6.10/2 |
| §4.3 a field block that does not decode is a connection error of type COMPRESSION_ERROR | MUST | covered | h2spec: http2/4.3/1 and the hpack cases below |
| §4.3, §6.8, §10.5.1 a field block is decoded whatever becomes of its stream (refused, after the final GOAWAY, refused as too large), to keep the compression state | MUST | covered | `lib::proto::h2::tests::streams_opened_after_the_final_goaway_are_ignored_whatever_they_send`, `lib::proto::h2::tests::a_block_that_expands_past_the_field_limit_is_answered_431_and_not_stored` |
| §4.3.1 after acknowledging a smaller SETTINGS_HEADER_TABLE_SIZE, the encoder "MUST start the next field block with a Dynamic Table Size Update" | MUST | covered | `lib::proto::h2::tests::the_clients_table_size_limit_is_honoured`, `lib::proto::h2::hpack::tests::a_smaller_peer_limit_is_announced_and_respected` |
| §4.3.1 a field block after the client acknowledged a smaller table must start with a size update | MUST | not applicable | the proxy never lowers its own SETTINGS_HEADER_TABLE_SIZE from 4,096 |

### Streams (§5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §5.1 frames a stream's state does not allow: PROTOCOL_ERROR on an idle stream, STREAM_CLOSED on a half-closed (remote) or closed one | MUST | covered | h2spec: http2/5.1/1 to http2/5.1/13 |
| §5.1 after a reset an endpoint "MUST minimally process and then discard" the frames still arriving; "Endpoints SHOULD NOT use timers for this purpose" | MUST, SHOULD | covered | the last 16 streams closed are remembered, with whether frames on them are expected, by count, not time. `lib::proto::h2::tests::frames_on_closed_streams_are_told_from_frames_on_their_way` |
| §5.1, §6.4 "An endpoint MUST NOT send frames other than PRIORITY on a closed stream"; §5.4.2 "MUST NOT send a RST_STREAM in response to a RST_STREAM" | MUST | covered | 1,500 requests reset before their answer draw no frame on any stream: `rapid_reset_ends_the_connection_having_started_little_work` |
| §5.1.1 an even stream identifier, or one below the last used, is a PROTOCOL_ERROR | MUST | covered | h2spec: http2/5.1.1/1, http2/5.1.1/2 |
| §5.1.2 a HEADERS frame past the advertised concurrent stream limit is "a stream error ... of type PROTOCOL_ERROR or REFUSED_STREAM" | MUST | covered | REFUSED_STREAM, and the connection goes on. h2spec: http2/5.1.2/1. `streams_past_the_limit_are_refused_and_the_connection_goes_on` |
| §5.2.1 "A sender MUST respect flow-control limits imposed by a receiver" | MUST | covered | h2spec: http2/6.9.1/1. `lib::proto::h2::tests::response_data_waits_for_the_clients_windows`, `a_window_opened_a_byte_at_a_time_gets_a_byte_at_a_time` |
| §5.2.2 "Endpoints MUST read and process HTTP/2 frames from the TCP receive buffer as soon as data is available" | MUST | deviation | the driver stops reading frames while 64 KiB of output waits for the client to read. Every frame it reads may queue a reply (PING, SETTINGS, a reset), so reading on for a client that takes nothing would let it grow the proxy's memory without end (CVE-2019-9512, CVE-2019-9515, CVE-2019-9517). The output that blocks reading is the client's to take, so a client that reads as it writes cannot deadlock. `a_client_that_reads_nothing_holds_bounded_memory_and_is_closed`, `lib::proto::h2::tests::a_client_that_does_not_read_gets_no_more_queued_than_the_high_mark` |
| §5.3.1 "A stream cannot depend on itself" (stream error PROTOCOL_ERROR) | MUST | covered | h2spec: http2/5.3.1/1, http2/5.3.1/2 |
| §5.3.2 "Servers SHOULD use other contextual information in determining priority of requests in the absence of any priority signals" | SHOULD | covered | the information is the length of the answers: streams take turns of one frame of up to 16 KiB, and the one with the least left to send goes first, so a client has the short answers without waiting for the long ones. After 16 frames the stream that has waited longest has its turn (`Turns`). Once answers wait, the kernel is given at most 32 KiB ahead of what it can send (`TCP_NOTSENT_LOWAT`), since what it holds goes before a shorter answer that comes later. `lib::proto::h2::tests::the_body_with_the_least_left_goes_first_but_never_keeps_another_waiting_for_long` |
| §5.4.1 a connection error: GOAWAY with the last stream received, "then ... MUST close the TCP connection" | SHOULD, MUST | covered | after the GOAWAY the proxy reads up to 64 KiB more for at most a second, so that the client reads the GOAWAY before the close. A client that sends more than that gets a reset. h2spec's connection error cases; each attack test here reads the GOAWAY and then the close (`Raw::goaway`). |
| §5.5 "Implementations MUST ignore unknown or unsupported values in all extensible protocol elements"; an unknown frame inside a field block is a PROTOCOL_ERROR | MUST | covered | h2spec: http2/5.5/1, http2/5.5/2, http2/6.5.2/5 |

### Frame definitions (§6)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6.1 DATA on stream 0 (PROTOCOL_ERROR), on a stream not open (STREAM_CLOSED), with padding as long as the payload (PROTOCOL_ERROR) | MUST | covered | h2spec: http2/6.1/1 to http2/6.1/3 |
| §6.1 "The entire DATA frame payload is included in flow control, including the Pad Length and Padding fields" | none | covered | `lib::proto::h2::tests::padding_counts_against_the_windows_and_is_not_data` |
| §6.2 HEADERS on stream 0, with too much padding, or not followed by its CONTINUATION | MUST | covered | h2spec: http2/6.2/1 to http2/6.2/4 |
| §6.3 PRIORITY on stream 0 (PROTOCOL_ERROR); "a length other than 5 octets MUST be treated as a stream error ... FRAME_SIZE_ERROR" | MUST | covered | h2spec: http2/6.3/1, http2/6.3/2; `made_you_reset_ends_the_connection_having_started_little_work` sends 4-octet ones |
| §6.4 RST_STREAM on stream 0, on an idle stream, or not 4 octets long | MUST | covered | h2spec: http2/6.4/1 to http2/6.4/3 |
| §6.5 SETTINGS with ACK and a payload, on a stream, or not a multiple of 6 octets long | MUST | covered | h2spec: http2/6.5/1 to http2/6.5/3 |
| §6.5.2 SETTINGS_ENABLE_PUSH other than 0 or 1; SETTINGS_INITIAL_WINDOW_SIZE above 2^31-1; SETTINGS_MAX_FRAME_SIZE out of range | MUST | covered | h2spec: http2/6.5.2/1 to http2/6.5.2/4 |
| §6.5.2 "A server MUST NOT explicitly set this value to 1" (SETTINGS_ENABLE_PUSH) | MUST | covered | the proxy's SETTINGS leave it out: `lib::proto::h2::tests::the_server_speaks_first_and_acknowledges_the_clients_settings` |
| §6.5.2 "Servers SHOULD only set a zero value for short durations" (SETTINGS_MAX_CONCURRENT_STREAMS) | SHOULD | deviation | the proxy advertises `limits.maxStreams` as configured, for the connection's life. The config accepts 0, which refuses every request; nothing but the operator sets it. |
| §6.5.3 "The values in the SETTINGS frame MUST be processed in the order they appear" | MUST | covered | of the SETTINGS_INITIAL_WINDOW_SIZE values in a frame, the last moves the windows of the open streams, once, so a frame does not cost its settings times the streams (see the attacks below). The largest decides whether a window passed 2^31-1 on the way, as applying them in order does. h2spec: http2/6.5.3/1. `lib::proto::h2::tests::a_new_initial_window_moves_the_window_of_open_streams` |
| §6.5.3 "the recipient MUST immediately emit a SETTINGS frame with the ACK flag set" | MUST | covered | h2spec: http2/6.5.3/2 |
| §6.5.3 a SETTINGS frame not acknowledged in time "MAY issue a connection error ... SETTINGS_TIMEOUT" | MAY | covered | nothing waits on the acknowledgement: `a_client_that_never_acknowledges_settings_is_served` |
| §6.7 a PING is answered with its payload and ACK; an ACK is not answered; PING on a stream, or not 8 octets long | MUST | covered | h2spec: http2/6.7/1 to http2/6.7/4 |
| §6.7 "PING responses SHOULD be given higher priority than any other frame" | SHOULD | deviation | the ACK is queued when the PING is read, ahead of the response data the streams queue in the same turn, and behind output already queued and not yet taken by the client, 64 KiB at most. Output is never reordered: what is queued may be partly written. |
| §6.8 GOAWAY on a stream other than 0 | MUST | covered | h2spec: http2/6.8/1 |
| §6.8 "Endpoints SHOULD always send a GOAWAY frame before closing a connection"; "a receiver of a GOAWAY that has no more use for the connection SHOULD still send a GOAWAY frame" | SHOULD | covered | a connection whose client leaves with a GOAWAY, or does not send its preface within `timeouts.header`, gets a GOAWAY with NO_ERROR before the close. `e2e_h2::a_connection_the_proxy_closes_ends_with_its_goaway`. A client that takes nothing for `timeouts.keepAlive` is closed without one: it would not read it. |
| §6.8 graceful shutdown: "SHOULD send an initial GOAWAY frame with the last stream identifier set to 2^31-1", then the last stream after a round trip; "MUST NOT increase the value they send" | SHOULD, MUST | covered | the GOAWAY waits for the streams in progress, and if they take long, a GOAWAY of 2^31-1 goes out with a PING whose ACK times the final one. `lib::proto::h2::tests::a_shutdown_held_too_long_is_announced_with_the_ping_ahead_of_the_goaway`, `lib::proto::h2::tests::a_shutdown_holds_its_goaway_until_the_streams_in_progress_finish`. On SIGTERM: `e2e_h2::sigterm_sends_goaway_and_lets_open_streams_finish`, `e2e_h2::a_python_h2_client_loses_no_request_across_a_drain`. On handover to a new process: `e2e_upgrade::requests_in_flight_finish_on_the_old_process_while_the_new_one_serves` |
| §6.8 streams above the last stream identifier are ignored, but field blocks are decoded and DATA counted toward flow control | MUST | covered | `lib::proto::h2::tests::streams_opened_after_the_final_goaway_are_ignored_whatever_they_send` |
| §6.8 debug data "MUST have adequate safeguards" when logged or stored | MUST | not applicable | the client's debug data is neither logged nor stored |
| §6.9 a WINDOW_UPDATE increment of 0 (a stream error on a stream, a connection error on the connection); not 4 octets long | MUST | covered | h2spec: http2/6.9/1 to http2/6.9/3 |
| §6.9.1 "A sender MUST NOT allow a flow-control window to exceed 2^31-1"; a WINDOW_UPDATE past it ends the stream or the connection | MUST | covered | h2spec: http2/6.9.1/2, http2/6.9.1/3 |
| §6.9.2 a new SETTINGS_INITIAL_WINDOW_SIZE moves every stream window by the difference, negative ones included; past 2^31-1 is a FLOW_CONTROL_ERROR | MUST | covered | h2spec: http2/6.9.2/1 to http2/6.9.2/3. `lib::proto::h2::tests::a_new_initial_window_moves_the_window_of_open_streams` |
| §6.9, §5.2 data past a window the proxy advertised is a FLOW_CONTROL_ERROR | MUST | covered | `lib::proto::h2::tests::data_past_a_window_is_a_flow_control_error` |
| §6.9.3 a receiver that lowers its windows "MUST be prepared to receive data that exceeds this window size" | MUST | not applicable | the proxy never lowers SETTINGS_INITIAL_WINDOW_SIZE from the 1 MiB of its first SETTINGS |
| §6.10 CONTINUATION on stream 0, without a field block in progress, or followed by another frame | MUST | covered | h2spec: http2/6.10/1 to http2/6.10/6 |
| §6.6, §8.4 "servers MUST treat the receipt of a PUSH_PROMISE frame as a connection error ... of type PROTOCOL_ERROR" | MUST | covered | h2spec: http2/8.2/1 |

### Error codes (§7)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §7 "Unknown or unsupported error codes MUST NOT trigger any special behavior" | MUST | covered | h2spec: http2/7/1, http2/7/2 |

### HTTP semantics (§8)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §8.1 "Trailers MUST NOT include pseudo-header fields"; a HEADERS frame without END_STREAM after the request's is malformed | MUST | covered | h2spec: http2/8.1/1, http2/8.1.2.1/3. `lib::proto::h2::tests::trailers_end_a_request_body` |
| §8.1 a request's trailer section, and an origin's | none | covered | trailers are checked as a head is, and as many are taken: `limits.maxHeaderFields` of a client, 256 of an origin. They pass both ways between a client and an HTTP/2 origin, and are dropped where the origin speaks HTTP/1.1 (proxy.md, RFC 9110 §6.5.1). `lib::proto::h2::tests::trailers_end_a_request_body`, `lib::proto::h2::tests::a_request_has_no_more_trailers_than_header_fields`, `lib::proto::h2::client::tests::a_response_has_no_more_trailers_than_header_fields`, `e2e_http2::a_request_and_its_response_keep_their_trailers_over_http2` |
| §8.1 a server that answered before the end of the request may ask it to stop with RST_STREAM(NO_ERROR) | MAY | covered | up to 64 KiB more is read and dropped, then NO_ERROR. `lib::proto::h2::tests::the_rest_of_a_request_is_dropped_after_its_answer_up_to_a_point` |
| §8.1.1 "Malformed requests ... MUST be treated as a stream error ... of type PROTOCOL_ERROR"; intermediaries "MUST NOT forward a malformed request" | MUST | covered | h2spec's §8.1.2 cases on the proxied route. `lib::proto::h2::tests::malformed_requests_are_reset_and_the_connection_goes_on` |
| §8.1.1 a content-length that does not equal the sum of the DATA payloads makes the request malformed | MUST | covered | h2spec: http2/8.1.2.6/1, http2/8.1.2.6/2. `lib::proto::h2::tests::data_has_to_add_up_to_the_declared_length` |
| §8.2 "Field names MUST be converted to lowercase"; uppercase makes the request malformed | MUST | covered | h2spec: http2/8.1.2/1 |
| §8.2.1 a field name with a character in 0x00-0x20, 0x41-0x5a, 0x7f-0xff or a colon; a value with NUL, LF or CR | MUST | covered | `lib::proto::h2::tests::malformed_requests_are_reset_and_the_connection_goes_on` |
| §8.2.1 "A field value MUST NOT start or end with an ASCII whitespace character" | MUST | covered | a request with such a value, in a pseudo-header field or a trailer too, is reset with PROTOCOL_ERROR. `lib::proto::h2::tests::whitespace_around_a_value_makes_a_request_malformed`, `lib::proto::h2::tests::trailers_with_connection_specific_fields_or_padded_values_are_malformed` |
| §8.2.1 implementations "SHOULD validate field names and values according to their definitions" in RFC 9110 §5.1, §5.5 | SHOULD | covered | names are token characters without uppercase, values hold no control byte but HTAB (`NAME_BYTE`, `clean` in `engine.rs`), as the HTTP/1.1 parser the request goes on to requires. Same tests. |
| §8.2.1 "When a request message violates one of these requirements, an implementation SHOULD generate a 400" | SHOULD | deviation | the request is reset with PROTOCOL_ERROR and no response, as §8.1.1 requires; a 400 would end the stream, after which no RST_STREAM may follow on it (§5.1). HTTP/3 does the same (http3.md, §4.1.2). |
| §8.2.2 connection-specific fields make a message malformed; TE "MUST NOT contain any value other than "trailers"" | MUST | covered | h2spec: http2/8.1.2.2/1, http2/8.1.2.2/2. `lib::proto::h2::tests::malformed_requests_are_reset_and_the_connection_goes_on` |
| §8.2.2 the same, in a trailer section | MUST | covered | trailers with Connection, Transfer-Encoding or TE: gzip reset the request with PROTOCOL_ERROR. `lib::proto::h2::tests::trailers_with_connection_specific_fields_or_padded_values_are_malformed` |
| §8.2.2 "An intermediary transforming an HTTP/1.x message to HTTP/2 MUST remove connection-specific header fields" | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_http2_and_http3_clients` |
| §8.2.3 cookie field lines "MUST be concatenated into a single octet string using the two-octet delimiter of 0x3b, 0x20" before an HTTP/1.1 context | MUST | covered | `cookie_crumbs_reach_the_origin_as_one_field` |
| §8.3 undefined pseudo-header fields, response ones in a request, one after a regular field, or one repeated make a request malformed | MUST | covered | h2spec: http2/8.1.2.1/1, http2/8.1.2.1/2, http2/8.1.2.1/4, http2/8.1.2.3/5 to http2/8.1.2.3/7 |
| §8.3.1 "exactly one valid value for the ":method", ":scheme", and ":path" pseudo-header fields"; :path "MUST NOT be empty"; `*` only for OPTIONS | MUST | covered | h2spec: http2/8.1.2.3/1 to http2/8.1.2.3/4. `lib::proto::h2::tests::requests_that_cannot_be_routed_start_with_their_status` |
| §8.3.1 :path "includes the path and query parts of the target URI": no fragment | MUST | covered | a raw `#` is refused with 400, since an HTTP/1.1 origin may cut the target there ([http1.md](http1.md), §3): `lib::proto::h2::tests::requests_that_cannot_be_routed_start_with_their_status` |
| §8.3.1 ":authority" "MUST NOT include the deprecated userinfo subcomponent" | MUST | covered | refused with 400: `lib::proto::h2::tests::requests_that_cannot_be_routed_start_with_their_status` |
| §8.3.1 the recipient "MUST NOT use the Host header field to determine the target URI if ":authority" is present"; one whose Host names another entity SHOULD be malformed | MUST, SHOULD | covered | routed by :authority, and a Host that differs (compared without regard to case) is refused with 400 and reaches no origin. `conformance_proxy::an_http2_request_whose_host_disagrees_with_its_authority_is_refused` |
| §8.3.1 an intermediary that generates a Host for HTTP/1.1 "MUST use the value from the ":authority" pseudo-header field" | MUST | covered | `cookie_crumbs_reach_the_origin_as_one_field` |
| §8.3.2 ":status" "MUST be included in all responses" | MUST | covered | every response the proxy writes starts with it (`Engine::send_head`); every test here reads it |
| §8.4 server push | MAY | not applicable | the proxy sends no PUSH_PROMISE |
| §8.5 a CONNECT "MUST" omit :scheme and :path and name its target in :authority; one that does not conform is malformed | MUST | covered | one with :scheme or :path, or no :authority, is reset with PROTOCOL_ERROR. `lib::proto::h2::tests::a_connect_with_a_scheme_or_a_path_or_no_authority_is_malformed` |
| §8.5 a well-formed CONNECT | none | covered | no tunnel is served: 501 (RFC 9110 §9.1), and nothing reaches an origin. `e2e_h2::connect_is_not_implemented` |
| §8.6 "HTTP/2 removes support for the 101 (Switching Protocols) informational status code"; Upgrade is connection-specific | none | covered | an HTTP/2 request with Upgrade is malformed (`lib::proto::h2::tests::malformed_requests_are_reset_and_the_connection_goes_on`), and only an HTTP/1.1 request asks an origin to switch (`wants_upgrade`, `src/proxy/mod.rs`) |
| §8.7 REFUSED_STREAM only for a stream not processed; a GOAWAY's last stream at least that of any stream processed | MUST | covered | refused requests reach no origin: `streams_past_the_limit_are_refused_and_the_connection_goes_on`. `lib::proto::h2::tests::a_shutdown_with_no_stream_in_progress_names_the_last_stream_at_once` |

### Connection management and TLS (§9)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §9.1 "the terminating endpoint SHOULD first send a GOAWAY"; idle connections may be closed | SHOULD | covered | a connection without streams for `timeouts.keepAlive` shuts down with a GOAWAY: `e2e_h2::an_idle_connection_closes_and_an_open_stream_keeps_it`. The other closes: §6.8 above. |
| §9.1.1 a server not authoritative for a request "can" answer 421 | MAY | covered | a host the proxy serves no site for, on TLS: `a_request_for_a_host_without_a_site_is_misdirected`. A host it serves is served on any of its connections, whatever the SNI. |
| §9.2 "MUST use TLS version 1.2 ... or higher"; "MUST support the Server Name Indication" | MUST | covered | TLS 1.3 and 1.2 only (`server_config`, `src/tls/mod.rs`); the certificate follows the SNI: `lib::tls::tests::sni_selects_exact_then_one_label_wildcard` |
| §9.2.1 over TLS 1.2, "MUST disable compression" and "MUST disable renegotiation"; §10.6 no generic stream compression | MUST | untested | rustls implements neither TLS compression nor renegotiation |
| §9.2.2 over TLS 1.2, "SHOULD NOT use any of the prohibited cipher suites"; "MUST support TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" with P-256 | SHOULD, MUST | untested | the TLS 1.2 suites are ECDHE with AES-GCM or ChaCha20-Poly1305, none prohibited, the required one among them (`SERVER_CIPHER_SUITES`, `src/tls/mod.rs`); P-256 is among aws-lc-rs's default groups |
| §9.2.3 "HTTP/2 servers MUST NOT send post-handshake TLS 1.3 CertificateRequest messages" | MUST | untested | the server asks no client certificate (`with_no_client_auth`, `src/tls/mod.rs`) |

### Security considerations (§10)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §10.3 an intermediary "MUST validate fields according to the rules in Section 8.2 before translating a message"; fields that require removal are removed | MUST | covered | §8.2 above; h2spec's §8.1.2 cases run on the proxied route |
| §10.5 "Implementations SHOULD track the use of these features and set limits on their use" | SHOULD | covered | the limits at the top, and the attacks below |
| §10.5.1 a server that receives a larger field block than it is willing to handle "can send an HTTP 431" | none | covered | `field_blocks_that_decode_past_the_limits_are_refused_unkept` |
| §10.6 "Compression MUST NOT be used if the source of data cannot be reliably determined" | MUST | deviation | a route's `encode` step compresses response content when the route asks for it, as any HTTP server does, and only then; whether a response mixes secrets with what an attacker controls is for the operator who configures the route to know |
| §10.7 "Intermediaries SHOULD retain padding for DATA frames" | SHOULD | not applicable | requests go on over HTTP/1.1, which has no padding |

## Attacks

Each row names the attack, the advisory that made it known, and the tests that hold the proxy to it. Those in `tests/conformance_h2.rs` that send the attack also check that others are served, and bound the proxy's memory and CPU, as described above.

| Attack | Level | Status | Evidence |
|---|---|---|---|
| Rapid Reset (CVE-2023-44487): streams opened and reset at once | defense | covered | a reset drops the stream's work before the next frame is read, so one in the read that opened the stream never starts; resets of streams still being answered are paid from the budget. 1,500 pairs end with ENHANCE_YOUR_CALM, fewer than 100 having reached the origin. `rapid_reset_ends_the_connection_having_started_little_work`, `lib::proto::h2::tests::rapid_resets_cancel_at_once_and_overdraw_the_budget`, `e2e_h2::rst_stream_cancels_the_upstream_request` |
| MadeYouReset (CVE-2025-8671): frames that make the server reset the stream itself, while a server that counts only the client's resets goes on with its work | defense | covered | every stream error drops the stream's work and is paid from the budget. Requests followed by six kinds of fault (a WINDOW_UPDATE of 0 or past 2^31-1, DATA past the content-length, trailers without END_STREAM, a 4-octet PRIORITY, a stream depending on itself) are each reset with their code, and the connection then ends with ENHANCE_YOUR_CALM. `made_you_reset_ends_the_connection_having_started_little_work` |
| Reset flood (CVE-2019-9514): invalid frames that each draw a RST_STREAM | defense | covered | as MadeYouReset |
| CONTINUATION flood (CERT/CC VU#421644, 2024): a field block that never ends | defense | covered | CONTINUATION frames are paid from the budget, a block's bytes stop at 64 KiB, and an unfinished block ends at `timeouts.header`. `a_field_block_that_never_ends_is_bounded_in_frames_and_bytes`, `a_field_block_left_unfinished_ends_the_connection_at_the_header_timeout`, `lib::proto::h2::tests::a_field_block_in_many_frames_is_bounded_in_frames_and_bytes` |
| HPACK bomb (CVE-2016-6581 and kin): a small block that names a large table entry many times | defense | covered | decoded fields are counted against 64 KiB and `limits.maxHeaderFields`, and none is kept past either. 50 blocks of 16 KiB that decode to 48 MB each are answered 431. `field_blocks_that_decode_past_the_limits_are_refused_unkept`, `lib::proto::h2::tests::a_block_that_expands_past_the_field_limit_is_answered_431_and_not_stored`, `lib::proto::h2::tests::trailers_that_expand_past_the_field_limit_are_a_stream_error` |
| 0-length headers leak (CVE-2019-9516) | defense | covered | 4,000 empty fields count as fields and as 32 octets each: 431, nothing kept. `field_blocks_that_decode_past_the_limits_are_refused_unkept` |
| Dynamic table size updates | defense | covered | an update above 4,096 or after a field is a COMPRESSION_ERROR (h2spec: hpack/4.2/1, hpack/6.3/1); 10,000 at the start of a block cost what they weigh. `field_blocks_that_decode_past_the_limits_are_refused_unkept`, `lib::proto::h2::hpack::tests::a_size_update_shrinks_and_regrows_the_table` |
| SETTINGS flood (CVE-2019-9515) | defense | covered | each SETTINGS after the first is paid from the budget. `floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget` |
| SETTINGS frames of window changes (the large SETTINGS frame of CVE-2020-11080, against the cost of moving stream windows) | defense | covered | a frame costs its settings plus the streams held, not their product (§6.5.3 above). 600 frames of 2,730 SETTINGS_INITIAL_WINDOW_SIZE each, with 128 streams held open, cost the proxy 70 to 90 ms of CPU in a debug build, where 200 frames of a setting that touches no stream cost 20 ms (measured). `a_settings_frame_of_window_changes_costs_its_settings_plus_its_streams` |
| An unacknowledged SETTINGS | defense | covered | nothing waits on it: `a_client_that_never_acknowledges_settings_is_served` |
| PING flood (CVE-2019-9512) | defense | covered | each PING is paid from the budget. `floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget` |
| Empty frames flood (CVE-2019-9518): DATA without data, frames of unknown type, empty CONTINUATION | defense | covered | each is paid from the budget. `floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget`, `a_field_block_that_never_ends_is_bounded_in_frames_and_bytes` |
| Resource loop (CVE-2019-9513): PRIORITY frames that reshuffle a priority tree | defense | covered | no priority tree is kept (RFC 9218 below), and each PRIORITY, on an idle stream or an open one, is paid from the budget. `floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget` |
| Data dribble (CVE-2019-9511): a window opened a byte at a time | defense | covered | 20,000 updates of 1 draw 20,000 bytes in at most as many frames; 100,000 updates of the connection's window draw nothing. `a_window_opened_a_byte_at_a_time_gets_a_byte_at_a_time` |
| Internal data buffering (CVE-2019-9517): large responses to a client that reads none | defense | covered | at most 64 KiB of output is queued, an origin's body is read a piece at a time as it is queued, reading stops while output waits, and the connection closes `timeouts.keepAlive` after the client last took a byte. 100 streams that each ask for 1 MiB grow the proxy by 2.4 MiB. `a_client_that_reads_nothing_holds_bounded_memory_and_is_closed`, `lib::proto::h2::tests::a_client_that_does_not_read_gets_no_more_queued_than_the_high_mark`, `lib::proto::h2::tests::a_slow_reader_holds_only_what_is_still_queued`. A `respond` body is copied for each answer and held whole until sent, so a connection holds at most `limits.maxStreams` copies of the configured body. |
| WINDOW_UPDATE abuse | defense | covered | increments of 0 and windows past 2^31-1 are errors (h2spec: http2/6.9/1, http2/6.9/2, http2/6.9.1/2, http2/6.9.1/3), and draw a reset paid from the budget on a stream (`made_you_reset_ends_the_connection_having_started_little_work`). Increments cost what they carry: `a_window_opened_a_byte_at_a_time_gets_a_byte_at_a_time` |
| Windows that never open: a client that holds a stream's work by giving it no window | defense | covered | a stream that waits for window is reset with CANCEL a second past `timeouts.keepAlive`, which drops its work. `a_stream_without_window_is_reset_after_the_keep_alive_timeout`, `lib::proto::h2::tests::a_stream_without_window_for_too_long_is_reset` |
| Stream limits | defense | covered | `limits.maxStreams` in progress, the rest refused, each refusal paid from the budget: 1,500 requests past the limit end with ENHANCE_YOUR_CALM, none having reached the origin. `streams_past_the_limit_are_refused_and_the_connection_goes_on` |
| A burst of requests on one connection, against the others on its core | defense | covered | 16 start at a time, and the others have a turn before the next 16. `a_burst_of_requests_leaves_other_connections_a_turn` |
| Idle streams: frames on streams not opened | defense | covered | anything but HEADERS or PRIORITY on an idle stream ends the connection (h2spec: http2/5.1/1 to http2/5.1/4); PRIORITY on one opens nothing and is paid from the budget (`floods_of_frames_that_cost_more_than_they_carry_end_at_the_budget`); a stream number skipped over is closed (`lib::proto::h2::tests::frames_on_closed_streams_are_told_from_frames_on_their_way`) |
| Compressors held by streams in flight: `encode` on responses that stream, on as many streams as the client opens and for as long as it reads slowly | defense | covered | a core holds at most 32 zstd and 256 gzip compressors for streamed bodies, and a response past that goes out uncompressed, over any protocol. Without a bound, 1,000 zstd streams hold 3.5 GiB of contexts (CWE-770). `lib::encode::tests::compressors_in_use_are_bounded_per_core` |
| Request bodies held in memory | defense | covered | the windows, given back only as the work reads: `lib::proto::h2::tests::reading_a_request_body_gives_the_windows_back`, `lib::proto::h2::tests::a_body_in_small_frames_is_queued_as_its_bytes_in_order`. The `h2_frames` fuzz target checks after every read that the windows and what is held against them stay in bounds (`Engine::check_windows`), and that the output stays within what a client that does not read can make the engine queue. |
| h2c smuggling: an HTTP/1.1 Upgrade to h2c that an origin takes | defense | covered | see §3.1 above |
| Request smuggling to an HTTP/1.1 origin: a name an origin could read as Content-Length or Transfer-Encoding (`transfer_encoding`), which would end the forwarded request elsewhere than the proxy does | defense | covered | answered 400, and nothing goes upstream: `conformance_proxy::a_name_an_origin_can_read_as_a_framing_field_is_refused_over_every_protocol`, `lib::proto::head::tests::a_name_an_origin_can_read_as_a_framing_field_is_answered_400` |

The fuzz targets `h2_frames`, `h2_hpack` and `h2_conn` (`fuzz/fuzz_targets/`) feed the frame reader, the HPACK decoder and the engine arbitrary input. `h2_origin` does the same as an origin, to the engine that [sends it requests](#as-a-client).

## RFC 7541: HPACK

The decoder keeps a dynamic table of 4,096 octets, the default SETTINGS_HEADER_TABLE_SIZE, which the proxy never changes. The encoder's table follows the client's setting, up to 4,096.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §2.3.3 an index past the static and dynamic tables is a decoding error | MUST | covered | h2spec: hpack/2.3.3/1, hpack/2.3.3/2 |
| §4.1, §4.4 entry sizes count 32 octets each; an entry larger than the table empties it | none | covered | `lib::proto::h2::hpack::tests::rfc_response_examples_evict`, `lib::proto::h2::hpack::tests::an_entry_larger_than_the_table_empties_it` |
| §4.2 a dynamic table size update "MUST occur at the beginning of the first header block following the change" | MUST | covered | an update after a field is a decoding error: h2spec: hpack/4.2/1. The encoder's: §4.3.1 above. |
| §5.1 "Integer encodings that exceed implementation limits ... MUST be treated as decoding errors" | MUST | covered | `lib::proto::h2::hpack::tests::integers_past_32_bits_and_truncated_ones_are_errors` |
| §5.2 Huffman padding longer than 7 bits, not of the EOS code's high bits, or holding EOS | MUST | covered | h2spec: hpack/5.2/1 to hpack/5.2/3 |
| §6.1 "The index value of 0 ... MUST be treated as a decoding error" | MUST | covered | h2spec: hpack/6.1/1 |
| §6.3 a size update above SETTINGS_HEADER_TABLE_SIZE "MUST be treated as a decoding error" | MUST | covered | h2spec: hpack/6.3/1 |
| §6.2.3 an intermediary re-encoding with HPACK "MUST" keep a never-indexed literal never indexed | MUST | covered | towards an HTTP/2 origin and back, in heads and trailers. `lib::proto::h2::tests::a_request_field_that_no_table_may_hold_is_known_as_one`, `lib::proto::h2::client::tests::a_field_that_no_table_may_hold_stays_out_of_them`, `lib::proto::h2::tests::a_head_with_a_field_that_no_table_may_hold_is_not_sent_as_one_without` |
| §6.2.3 the same, in a response from the cache | MUST | deviation | the cache keeps the fields of a response without the mark. What it stores goes to every client that asks for it, so it holds no secret of one |
| §7.1.3 a field that guards a secret stays out of the tables | none | untested | Set-Cookie is sent as a never-indexed literal (`Encoder::sensitive`, called from `Engine::send_head`) |

## RFC 8441: extended CONNECT

upstreamer does not offer extended CONNECT. Its origins are HTTP/1.1, WebSockets reach them by an HTTP/1.1 Upgrade, and a browser without SETTINGS_ENABLE_CONNECT_PROTOCOL opens a WebSocket over HTTP/1.1. Offering it would need a tunnel in the driver from a stream's DATA to an origin's upgraded connection, for nothing a client cannot get over HTTP/1.1.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §3 SETTINGS_ENABLE_CONNECT_PROTOCOL | MAY | not applicable | not sent. `extended_connect_is_not_offered` |
| §4 a request with :protocol to a server that has not sent the setting is malformed | MUST | covered | reset with PROTOCOL_ERROR, nothing reaches an origin. `extended_connect_is_not_offered` |

## RFC 9218: priorities

upstreamer serves streams without regard to priority signals of either scheme, and says so in its first SETTINGS frame with SETTINGS_NO_RFC7540_PRIORITIES set to 1.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §2.1 "If endpoints use SETTINGS_NO_RFC7540_PRIORITIES, they MUST send it in the first SETTINGS frame" and not change it | MUST | covered | `lib::proto::h2::tests::the_server_speaks_first_and_acknowledges_the_clients_settings` |
| §2.1 "Any value other than 0 or 1 MUST be treated as a connection error ... of type PROTOCOL_ERROR" | MUST | covered | a value above 1 ends the connection with PROTOCOL_ERROR. `lib::proto::h2::tests::no_rfc7540_priorities_is_0_or_1` |
| §2.1 "A server that receives SETTINGS_NO_RFC7540_PRIORITIES with a value of 1 MUST ignore HTTP/2 priority signals" | MUST | covered | PRIORITY frames and the priority fields of HEADERS are read for their errors only (§5.3.1, §6.3 above) |
| §2.1 a change of the value "MAY" be a connection error | MAY | not applicable | the value has no effect, so neither has a change |
| §5 the Priority header field | none | not applicable | forwarded to origins like any other field |
| §7.1 PRIORITY_UPDATE | none | not applicable | not implemented: a frame of type 0x10 is one of unknown type, discarded (RFC 9113 §5.5) and paid from the budget |

## Running it

```
cargo test --test conformance_h2 --test h2spec --test e2e_h2 --lib proto::h2
```

`tests/h2spec.rs` skips without h2spec unless `UPSTREAMER_REQUIRE_H2SPEC` is set, as the nix test check sets it.

## As a client

What RFC 9113 requires of upstreamer towards an origin of a proxy step with `http2`. The code is `src/proto/h2/client.rs` and `origin.rs`. Tests are in `tests/e2e_http2.rs`, or in `src/proto/h2/client/tests.rs` where they start with `lib::`. The fuzz target `h2_origin` and `lib::proto::h2::client::tests::any_origin` answer requests with frames in any order.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §3.3 a client that knows that a server supports HTTP/2 "can establish a TCP connection and send the connection preface (Section 3.4) followed by HTTP/2 frames"; §3.4 the preface "MUST be followed by a SETTINGS frame" | MUST | covered | `lib::proto::h2::client::tests::a_connection_starts_with_the_preface_and_waits_for_settings` |
| §3.2 over TLS, HTTP/2 is chosen by ALPN with "h2" | MUST | covered | An origin that does not choose it is a 502 with a log line. `an_https_origin_has_to_choose_h2` |
| §3.4 the server's preface is a SETTINGS frame; anything else is a PROTOCOL_ERROR | MUST | covered | `lib::proto::h2::client::tests::a_connection_starts_with_the_preface_and_waits_for_settings`, `an_origin_that_does_not_speak_http2_is_a_502` |
| §5.1.1 streams of a client have odd ids, each greater than the last | MUST | covered | `lib::proto::h2::client::tests::streams_have_ascending_odd_ids` |
| §5.1.2 "Endpoints MUST NOT exceed the limit set by their peer" on concurrent streams | MUST | covered | The request goes to another connection. `requests_share_a_connection_up_to_the_origins_limit` |
| §5.2, §6.9 flow control for DATA, on the stream and the connection; a window that a SETTINGS frame makes negative | MUST | covered | `lib::proto::h2::client::tests::data_waits_for_both_windows`, `lib::proto::h2::client::tests::a_window_can_become_negative` |
| §6.8 streams above the last one a GOAWAY names were not processed and can be retried; the others go on | none | covered | `a_goaway_moves_the_streams_above_its_last_one_and_keeps_the_others` |
| §8.7 "Requests that have not been processed have not failed; clients MAY automatically retry them" (REFUSED_STREAM) | MAY | covered | Once on another connection, whatever the method, if none of the body was read. `a_refused_stream_goes_to_another_connection_whatever_its_method` |
| §8.4 a client that turned push off treats PUSH_PROMISE as a PROTOCOL_ERROR | MUST | covered | `lib::proto::h2::client::tests::connection_errors` |
| Requests for an origin that reads slowly or not at all | defense | covered | 256 KiB of unwritten output, bodies stopping at 64 KiB, and the connection gets no more requests. With 64 KiB unwritten and no stream left it is closed: a request that a client gave up stays queued, since the compression state counts it. `lib::proto::h2::client::tests::requests_an_origin_does_not_read_are_queued_up_to_a_limit`, `lib::proto::h2::origin::tests::a_connection_full_of_requests_nobody_waits_for_is_closed` |
| §8.1.1 "Clients MUST NOT accept a malformed response" | MUST | covered | `a_malformed_response_is_a_502_and_malformed_trailers_a_reset`, `lib::proto::h2::client::tests::malformed_responses_are_stream_errors` |
| §8.1 "Trailers MUST NOT include pseudo-header fields", in a response | MUST | covered | `a_malformed_response_is_a_502_and_malformed_trailers_a_reset` |
| §8.2.2 connection-specific fields are not sent; TE only as "trailers" | MUST | covered | `lib::proxy::http2::tests::a_request_head_leaves_out_the_fields_for_one_hop`, `a_websocket_upgrade_reaches_an_http2_origin_as_a_plain_request` |
| §8.3.1 `:method`, `:scheme` and `:path` in every request; `:authority` from the client's Host | MUST | covered | `a_request_and_its_response_keep_their_trailers_over_http2` |
| §8.1 a server that ends its response early and sends RST_STREAM with NO_ERROR: "Clients MUST NOT discard responses as a result" | MUST | covered | `lib::proto::h2::client::tests::a_reset_after_the_whole_response_only_stops_the_request` |
