# HTTP/3 conformance

This page lists what RFC 9114 (HTTP/3), RFC 9204 (QPACK), RFC 9000 and RFC 9001 (QUIC and its TLS), RFC 7838 (`Alt-Svc`), RFC 8470 (early data) and RFC 9218 (priorities) require of upstreamer as an HTTP/3 server, and what shows it holds.

upstreamer serves HTTP/3 with quinn-proto 0.11 (QUIC, without IO), rustls (TLS 1.3), a driver of its own that reads, sends and keeps the timers (`src/net/quic.rs`), and an HTTP/3 layer of its own on the streams. quinn-proto builds from the commit of quinn's 0.11.x branch `Cargo.toml` names. The HTTP/3 layer is `src/proto/h3`:

- `frame.rs` reads frames. It judges each by its type as soon as the type is in, whether or not a length follows, and by its declared length before its payload is held.
- `conn.rs` holds the connection, its control stream and the QPACK streams of both sides.
- `request.rs` reads a request stream in the order of a request and writes its response.

`src/proto/qpack.rs` decodes and encodes field sections, and `src/proto/head.rs` judges a request head, as it does for HTTP/2. `src/proto/h3.rs` drives a connection: it hands each request to the pipeline and writes the response. The QUIC transport settings come from `limits` and `timeouts` (`src/proto/h3.rs`, `transport`), and TLS from `src/tls/mod.rs`.

The requirements quinn meets are listed too: they hold for upstreamer only as long as the dependency and upstreamer's configuration of it do. h3 and h3-quinn are the client the tests drive the proxy with, and no part of the proxy.

Status:

- **covered**: upstreamer behaves as required, and the evidence names a test that drives the binary over a socket and fails if that breaks.
- **open**: upstreamer does not, and not on purpose.
- **deviation**: upstreamer does otherwise on purpose; the evidence gives the reason.
- **untested**: upstreamer behaves as required by construction, shown in the code cited, and no test here drives it.
- **not applicable**: the requirement binds a role or a feature upstreamer does not have.

Tests named without a file are in `tests/conformance_h3.rs`. `h3spec:` names a case of [h3spec](https://github.com/kazu-yamamoto/h3spec) 0.1.15, which `tests/h3spec.rs` runs against the binary. A listed case passes, unless the row says it is excluded there.

## RFC 9114: HTTP/3

### Malformed requests (§4.1.2, §4.2, §4.3, §4.4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1.2 "Malformed requests or responses that are detected MUST be treated as a stream error of type H3_MESSAGE_ERROR." | MUST | covered | a malformed request is stopped and reset with H3_MESSAGE_ERROR, with no response. `malformed_requests_are_reset_with_h3_message_error` (tests/e2e_h3.rs) |
| §4.1.2 a request "is malformed if the value of the Content-Length header field does not equal the sum of the DATA frame lengths received" | MUST | covered | a body shorter or longer than its length, and a length with no body, are reset and never reach the origin. Same test. A body a route never reads is never counted. |
| §4.1.2 a content-length that is not a length, or two that disagree (RFC 9110 §8.6) | MUST | covered | `5x`, `+5`, and `5` with `6` are reset. Same test. |
| §4.2 "any message containing connection-specific fields MUST be treated as malformed" | MUST | covered | `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding` and `upgrade` are reset. Same test; h3spec: "MUST treat a request with connection as malformed" and its four siblings. |
| Request smuggling to an HTTP/1.1 origin: a name an origin could read as Content-Length or Transfer-Encoding (`transfer_encoding`), which would end the forwarded request elsewhere than the proxy does | defense | covered | answered 400, and nothing goes upstream: `conformance_proxy::a_name_an_origin_can_read_as_a_framing_field_is_refused_over_every_protocol`, `lib::proto::head::tests::a_name_an_origin_can_read_as_a_framing_field_is_answered_400` |
| §4.2 TE "MUST NOT contain any value other than "trailers"" | MUST | covered | `te: gzip` is reset, `te: trailers` is served. Same test; h3spec: "MUST treat a request with te as malformed", "MUST accept TE with trailers". |
| §4.2 "A request or response containing uppercase characters in field names MUST be treated as malformed." | MUST | covered | `malformed_pseudo_headers_and_names_reset_the_request` |
| §10.3 "Requests or responses containing invalid field names MUST be treated as malformed." | MUST | covered | a request with any field name that is not a token (RFC 9110 §5.1) is reset with H3_MESSAGE_ERROR. `a_field_name_that_is_no_token_resets_the_request` (tests/conformance_h3.rs) sends every byte that is no token character, and the empty name; the `h3_conn` fuzz target holds every accepted head to it. |
| §4.3.1 "All HTTP/3 requests MUST include exactly one value for the :method, :scheme, and :path pseudo-header fields" (a missing one) | MUST | covered | h3spec: "MUST send H3_MESSAGE_ERROR if mandatory pseudo-header fields are absent" |
| §4.3.1 the same, a repeated pseudo-header | MUST | covered | the request is reset with H3_MESSAGE_ERROR. `a_pseudo_header_or_host_repeated_or_out_of_order_resets_the_request` (tests/e2e_h3.rs); h3spec: "MUST send H3_MESSAGE_ERROR if a pseudo-header is duplicated". |
| §4.1.2, §4.3 "pseudo-header fields after fields" make a message malformed | MUST | covered | the request is reset with H3_MESSAGE_ERROR. Same test; h3spec: "MUST send H3_MESSAGE_ERROR if pseudo-header fields exist after fields". |
| §4.3 prohibited pseudo-header fields make a message malformed | MUST | covered | h3spec: "MUST send H3_MESSAGE_ERROR if prohibited pseudo-header fields are present" |
| §4.3.1 :path "MUST NOT be empty for "http" or "https" URIs" | MUST | covered | `malformed_pseudo_headers_and_names_reset_the_request` |
| §4.3.1 :authority and Host: "If both fields are present, they MUST contain the same value." | MUST | covered | a request whose two differ is reset: `malformed_pseudo_headers_and_names_reset_the_request`. So is one with two Host fields (RFC 9110 §7.2): `a_pseudo_header_or_host_repeated_or_out_of_order_resets_the_request` (tests/e2e_h3.rs) |
| §4.4 "A CONNECT request that does not conform to these restrictions is malformed." (:scheme or :path present) | MUST | covered | such a CONNECT is reset with H3_MESSAGE_ERROR. `malformed_requests_are_reset_with_h3_message_error` (tests/e2e_h3.rs) |
| §4.4 a well-formed CONNECT: the proxy opens no tunnel | n/a | covered | it is answered 501 (RFC 9110 §9.1, §15.6.2), as on HTTP/1.1 and HTTP/2. `a_connect_request_is_not_implemented` |
| §4.2.2 "A server that receives a larger field section than it is willing to handle can send an HTTP 431" | none | covered | a head is counted as it is decoded, by its fields and by its size, and one past either limit is answered 431: `a_head_of_many_thousand_fields_is_refused_and_the_proxy_goes_on`, `a_head_with_too_many_fields_is_refused` (tests/e2e_h3.rs), `a_head_that_decodes_to_more_than_the_limit_is_answered_431` (unit, `src/proto/h3/harness.rs`). |

### Request and response streams (§4.1)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1 "The error code H3_NO_ERROR SHOULD be used when requesting that the client stop sending on the request stream." | SHOULD | covered | a route that answers before reading the body stops the stream with H3_NO_ERROR. `a_response_sent_before_the_end_of_a_body_stops_it_with_h3_no_error` (tests/e2e_h3.rs) |
| §4.1 a server MAY "abort reading the request stream, send a complete response, and cleanly close the sending part of the stream" without a stop that aborts the process | MAY | covered | `a_body_left_unread_while_more_is_coming_leaves_the_core_serving` (tests/e2e_h3.rs) |
| §4.1 a request may end with "one HEADERS frame containing the trailer section"; §4.1.2 malformed trailers | MUST | covered | trailers are decoded and checked as a head's fields are (names in lower case that are tokens, no pseudo-header, no connection-specific field), and as many are taken, `limits.maxHeaderFields`. They go on to an HTTP/2 origin, whose own come back: `e2e_http2::an_http3_client_and_an_http2_origin_exchange_trailers_as_they_stream`. An HTTP/1.1 origin is sent the body without them. Malformed ones reset the request with H3_MESSAGE_ERROR. `trailers_are_checked_and_kept_from_the_origin` (tests/e2e_h3.rs), `lib::proto::trailers::tests::every_trailer_counts_towards_the_field_limit` |
| §4.1.1 "If a client-initiated stream terminates without enough of the HTTP message to provide a complete response, the server SHOULD abort its response stream with the error code H3_REQUEST_INCOMPLETE." | SHOULD | covered | a stream that ends, or is reset, before it carried a HEADERS frame is reset with the code, and the connection goes on: `a_stream_that_ends_before_a_request_is_reset_with_h3_request_incomplete` (tests/e2e_h3.rs) |
| §4.1 "After sending a final response, the server MUST close the stream for sending." | MUST | covered | every response is read to its end: `a_megabyte_streams_both_ways_with_and_without_a_length` (tests/e2e_h3.rs) |
| §4.1.2 a response without content can carry its Content-Length | n/a | covered | HEAD keeps the origin's length: `curl_gets_and_moves_a_megabyte_both_ways_over_h3` (tests/e2e_h3.rs, needs curl with HTTP/3) |
| §4.2 "An endpoint MUST NOT generate an HTTP/3 field section containing connection-specific fields"; "An intermediary transforming an HTTP/1.x message to HTTP/3 MUST remove connection-specific header fields" | MUST | covered | `connection_specific_fields_of_an_origin_stay_off_h3_responses`, which also shows response names lowercase |

### Connection shutdown (§5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §5 "the terminating endpoint SHOULD first send a GOAWAY frame"; §5.2 graceful shutdown by GOAWAY | SHOULD | covered | on SIGTERM: `drain_sends_goaway_and_finishes_open_requests` (tests/e2e_h3.rs), `sigterm_finishes_requests_in_flight_on_every_protocol_and_exits_0` (tests/lifecycle.rs). On handover to a new process: `requests_in_flight_finish_on_the_old_process_while_the_new_one_serves` (tests/e2e_upgrade.rs). |
| §5.2 requests below the GOAWAY identifier are processed; those at or above it are not | MUST | covered | `drain_sends_goaway_and_finishes_open_requests`: the request in flight finishes, a later one is refused, and the connection closes with H3_NO_ERROR. |
| §5.2 "Once all accepted requests and pushes have been processed, the endpoint can permit the connection to become idle, or it MAY initiate an immediate closure of the connection.": a response still on its way | MAY | covered | the drain waits for the acknowledgement of each stream's end, as long as `timeouts.shutdown` lets it, and gives up a client that sends nothing for 3 s. A short time without a packet to send does not show that every response arrived: on a path that goes quiet only probes go out, ever further apart (RFC 9002 §6.2). `a_drain_delivers_responses_over_a_path_that_goes_quiet`, `a_drain_gives_up_on_a_client_that_has_gone` (tests/e2e_h3.rs). |
| §4.1.1 a refused request "SHOULD abort its response stream with the error code H3_REQUEST_REJECTED"; "Servers MUST NOT use the H3_REQUEST_REJECTED error code for requests that were partially or fully processed." | SHOULD, MUST | covered | `reject` in `src/proto/h3.rs` stops and resets only streams at or past the GOAWAY identifier, which never reach the pipeline. `a_request_past_the_goaway_is_reset_with_h3_request_rejected` (tests/e2e_h3.rs): the request opened during the drain is reset with the code, and the one in flight is answered. |
| §5.2 "Receiving a GOAWAY containing a larger identifier than previously received MUST be treated as a connection error of type H3_ID_ERROR." | MUST | covered | h3spec: "MUST send H3_ID_ERROR if GOAWAY goes up" |
| §5.1 idle connections: the QUIC idle timeout | n/a | covered | see RFC 9000 §10.1 below |

### Streams (§6)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6.2 "the transport parameters sent by both clients and servers MUST allow the peer to create at least three unidirectional streams" | MUST | covered | quinn's default of 100. Every h3 client in the tests opens its control, encoder and decoder streams. h3spec opens them in each HTTP/3 case. |
| §6.2 "Recipients of unknown stream types MUST either abort reading of the stream or discard incoming data" | MUST | covered | stopped with H3_STREAM_CREATION_ERROR: `a_unidirectional_stream_of_unknown_type_is_stopped_and_the_connection_goes_on` |
| §6.2.1 a second control stream "MUST be treated as a connection error of type H3_STREAM_CREATION_ERROR" | MUST | covered | h3spec: "MUST send H3_STREAM_CREATION_ERROR if a second control stream is opened" |
| §6.2.1 "If either control stream is closed at any point, this MUST be treated as a connection error of type H3_CLOSED_CRITICAL_STREAM." | MUST | covered | h3spec: "MUST send H3_CLOSED_CRITICAL_STREAM if a control stream is closed" |
| §6.2.1 a first control frame other than SETTINGS "MUST be treated as a connection error of type H3_MISSING_SETTINGS" | MUST | covered | h3spec: "MUST send H3_MISSING_SETTINGS if the first control frame is not SETTINGS" |
| §6.2.2 "if a server receives a client-initiated push stream, this MUST be treated as a connection error of type H3_STREAM_CREATION_ERROR" | MUST | covered | the connection is closed with H3_STREAM_CREATION_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_STREAM_CREATION_ERROR if a client opens a push stream". |
| §4.6 server push | MAY | not applicable | upstreamer never pushes: it sends no PUSH_PROMISE. |

### Frames (§7)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1 "Receipt of an invalid sequence of frames MUST be treated as a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if DATA is received before HEADERS". DATA or HEADERS after the trailers: `a_frame_after_the_trailers_closes_with_h3_frame_unexpected` (tests/e2e_h3.rs) |
| §7.1 "When a stream terminates cleanly, if the last frame on the stream was truncated, this MUST be treated as a connection error of type H3_FRAME_ERROR." | MUST | covered | a DATA frame cut short by FIN closes the connection with H3_FRAME_ERROR, so an origin never gets a body cut short as complete. `a_data_frame_cut_short_by_the_end_of_the_stream_closes_with_h3_frame_error` (tests/e2e_h3.rs) |
| §7.1 a frame payload "that terminates before the end of the identified fields MUST be treated as a connection error of type H3_FRAME_ERROR" | MUST | covered | a SETTINGS frame cut mid-parameter closes the connection with H3_FRAME_ERROR. `a_frame_cut_inside_its_fields_or_on_the_wrong_stream_closes_with_its_code` (tests/e2e_h3.rs); h3spec: "MUST send H3_FRAME_ERROR if a SETTINGS frame stops mid-parameter". |
| §7.1 a payload "that contains additional bytes after the identified fields" (the same error) | MUST | covered | bytes after the identifier of CANCEL_PUSH, GOAWAY or MAX_PUSH_ID close the connection with H3_FRAME_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_FRAME_ERROR if MAX_PUSH_ID has octets after its push ID". |
| §7.2.1, §7.2.2 DATA or HEADERS on the control stream: H3_FRAME_UNEXPECTED | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if a DATA frame is received on a control stream" and the HEADERS case |
| §7.2.3 "Receiving a CANCEL_PUSH frame on a stream other than the control stream MUST be treated as a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | a request stream refuses CANCEL_PUSH, SETTINGS, GOAWAY and MAX_PUSH_ID by their type, with H3_FRAME_UNEXPECTED, even when the payload is malformed. `a_frame_cut_inside_its_fields_or_on_the_wrong_stream_closes_with_its_code` (tests/e2e_h3.rs); h3spec: "MUST send H3_FRAME_UNEXPECTED if CANCEL_PUSH is received in a request stream". |
| §7.2.3 a CANCEL_PUSH naming a push ID above the maximum: H3_ID_ERROR | MUST | covered | the server promises no push, so any CANCEL_PUSH closes the connection with H3_ID_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_ID_ERROR if CANCEL_PUSH names a push ID not allowed". |
| §7.2.4 "If an endpoint receives a second SETTINGS frame on the control stream, the endpoint MUST respond with a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if a second SETTINGS frame is received" |
| §7.2.4.1 reserved HTTP/2 settings "MUST NOT be sent, and their receipt MUST be treated as a connection error of type H3_SETTINGS_ERROR" | MUST | covered | h3spec: "MUST send H3_SETTINGS_ERROR if HTTP/2 settings are included", "MUST NOT stop reading settings at a reserved identifier" |
| §7.2.4 "A receiver MAY treat the presence of duplicate setting identifiers as a connection error of type H3_SETTINGS_ERROR." | MAY | covered | a setting sent twice closes the connection with H3_SETTINGS_ERROR, whatever its values. `settings_repeated_or_past_any_use_close_the_connection` (tests/e2e_h3.rs); h3spec: "treats a repeated setting identifier as an error whatever its value". |
| §6.2.1, §7.2.2, §7.2.4, §7.2.5 a frame its stream may not carry, declared longer than the stream holds | MUST | covered | it closes the connection with the code it gets within the limit, H3_FRAME_UNEXPECTED, or H3_MISSING_SETTINGS ahead of the control stream's SETTINGS. `a_frame_out_of_place_is_refused_for_its_type_however_long` |
| §7.2.5 "A server MUST treat the receipt of a PUSH_PROMISE frame as a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if PUSH_PROMISE is received" |
| §7.2.7 "receipt of a MAX_PUSH_ID frame that contains a smaller value than previously received MUST be treated as a connection error of type H3_ID_ERROR" | MUST | covered | one lower than before closes the connection with H3_ID_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_ID_ERROR if MAX_PUSH_ID goes down". |
| §7.2.8 HTTP/2 frame types "MUST NOT be sent, and their receipt MUST be treated as a connection error of type H3_FRAME_UNEXPECTED" | MUST | covered | `an_http2_frame_type_closes_the_connection_with_h3_frame_unexpected` |
| §7.2.8, §9 reserved and unknown frame types: "Endpoints MUST NOT consider these frames to have any meaning upon receipt." | MUST | covered | h3spec: "MUST ignore a frame of unknown type, however long", run again when h3spec's client loses a key update (RFC 9001 §6.2 below). A long one is discarded as it arrives: `a_long_unknown_frame_on_the_control_stream_is_skipped_unbuffered`, `a_long_unknown_frame_on_a_request_stream_is_skipped_unbuffered` (tests/e2e_h3.rs). |

### Limits (§10.5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §10.5 "Implementations SHOULD track the use of these features and set limits on their use." Frames other than DATA | SHOULD | covered | a frame is judged from its type and its declared length before any of its payload is held. A request's HEADERS frame longer than `limits.maxHeadBytes` draws 431 unread. A frame the control stream carries longer than 1024 bytes, which 64 settings come to, closes the connection with H3_EXCESSIVE_LOAD. An unknown frame is discarded as it arrives. A frame that arrives in pieces is copied out of its packets as they arrive, since the packets take far more memory than the bytes in them: 128 heads of 32 KiB, fed half their bytes one per packet, grow the proxy by 4.1 MiB on Linux, the 4 MiB that 128 heads of 32 KiB come to, and held as packets they take 43 MiB. `a_head_frame_longer_than_any_head_is_refused_unread`, `a_head_frame_longer_than_max_head_bytes_draws_431_before_its_payload`, `heads_sent_a_byte_at_a_time_cost_what_arrived_and_end_at_the_header_timeout`, `settings_repeated_or_past_any_use_close_the_connection` and the two unknown-frame tests (tests/e2e_h3.rs); h3spec: "MUST NOT buffer an over-long frame on a control stream". |
| §10.5 the same, request data held per connection | SHOULD | deviation | quinn's default flow control holds up to 1.25 MB per stream with no connection-wide bound. With `limits.maxStreams` at 128, a connection whose bodies wait on a slow origin can hold 160 MB, where h2 holds at most 4 MiB. A connection-wide window would also cap one connection's upload rate, and quinn's defaults are kept until that is measured. |
| §10.5 the same, a request head that never completes | SHOULD | covered | a head that has not arrived whole within `timeouts.header` of its stream's opening is answered 408, as on h1, and the client is asked to stop sending with H3_NO_ERROR (§4.1). The connection goes on. What arrived of the head is released when the 408 is decided, not when it is written: a client that gives the stream no flow-control credit can hold the 408 back for the life of the connection. `heads_sent_a_byte_at_a_time_cost_what_arrived_and_end_at_the_header_timeout`, `a_head_answered_408_is_released_while_the_client_holds_the_408_back` (tests/e2e_h3.rs) |
| §10.5 the same, a request that neither sends its body nor ends | SHOULD | covered | a head carries no flag that says it has no body, so the request waits for a DATA frame or the end of its stream before it runs. Either has to come within `timeouts.keepAlive`, the silence a request body is allowed on h1 and h2. Past it the request is answered 408 without being run, and the client is asked to stop sending with H3_NO_ERROR: `a_request_whose_body_neither_starts_nor_ends_is_answered_408_after_keep_alive` (tests/conformance_h3.rs). |
| §10.5 the same, a GOAWAY its client does not take | SHOULD | covered | a client may give the control stream no flow-control credit past its SETTINGS, which holds back the GOAWAY of a drain (§5.2). The GOAWAY waits in a task of its own, and the drain goes on to finish the open streams and close with H3_NO_ERROR: `a_drain_closes_a_connection_whose_client_holds_the_goaway_back` (tests/conformance_h3.rs). |
| §10.5 the same, a response its client does not take | SHOULD | covered | the head and each chunk of a response have `timeouts.keepAlive` to be taken by the stream, and so does an early hint (103) passed on. Past it the stream is reset with H3_INTERNAL_ERROR and the connection goes on. A chunk is at most 64 KiB from a file or an origin, so a client whose window is full has to take that much per `keepAlive`. This stops the slow read (CWE-400): a client that reads nothing and sends PINGs to keep the connection from idling out would hold each response and its origin connection for the life of the connection, on up to `limits.maxStreams` streams. `a_stream_whose_client_takes_nothing_is_reset_after_keep_alive`, `an_early_hint_its_client_does_not_take_resets_the_stream_after_keep_alive` (tests/conformance_h3.rs) |
| §10.5 a field section's decoded size | SHOULD | covered | `limits.maxHeadBytes` bounds a HEADERS frame before it is held and the fields it decodes to as they are counted (RFC 9114 §4.2.2), and `limits.maxHeaderFields` their number: `a_head_frame_longer_than_max_head_bytes_draws_431_before_its_payload`, `a_head_of_many_thousand_fields_is_refused_and_the_proxy_goes_on` (tests/e2e_h3.rs), `a_head_that_decodes_to_more_than_the_limit_is_answered_431` (unit, `src/proto/h3/harness.rs`) |

## RFC 9204: QPACK

`src/proto/qpack.rs` decodes without a dynamic table. The proxy sends neither `SETTINGS_QPACK_MAX_TABLE_CAPACITY` nor `SETTINGS_QPACK_BLOCKED_STREAMS`, so both are 0, and it opens its encoder and decoder streams and writes nothing on them past their types. Every response head is encoded there from the static table and literals, a 431 for a field section over the limit and a 408 for a late head included.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §2.2.3 a reference to a dynamic table entry that is not there "MUST treat this as a connection error of type QPACK_DECOMPRESSION_FAILED" | MUST | covered | h3spec: "MUST send QPACK_DECOMPRESSION_FAILED if a field line references a dynamic table entry that is not there" |
| §2.1.2 blocked streams beyond `SETTINGS_QPACK_BLOCKED_STREAMS` (0) | MUST | covered | any Required Insert Count above 0 draws QPACK_DECOMPRESSION_FAILED: same case |
| §3.1, §4.1.2 an invalid static index, a field line cut short, a badly padded Huffman string | MUST | covered | h3spec: the three QPACK_DECOMPRESSION_FAILED cases |
| §4.2 "Receipt of a second instance of either stream type MUST be treated as a connection error of type H3_STREAM_CREATION_ERROR." | MUST | covered | h3spec: "MUST send H3_STREAM_CREATION_ERROR if a second encoder stream is opened", and the decoder case |
| §4.2 "Closure of either unidirectional stream type MUST be treated as a connection error of type H3_CLOSED_CRITICAL_STREAM." | MUST | covered | the client's encoder and decoder streams are read as their data comes, and the end of either closes the connection with H3_CLOSED_CRITICAL_STREAM. `a_qpack_stream_that_ends_or_carries_a_refused_instruction_closes_the_connection` (tests/e2e_h3.rs); h3spec: the three H3_CLOSED_CRITICAL_STREAM cases for QPACK streams. |
| §4.3.1 "The decoder MUST treat a new dynamic table capacity value that exceeds this limit as a connection error of type QPACK_ENCODER_STREAM_ERROR." | MUST | covered | with a table capacity of 0, any instruction but a capacity of 0 closes the connection with QPACK_ENCODER_STREAM_ERROR. Same test; h3spec: "MUST send QPACK_ENCODER_STREAM_ERROR if a new dynamic table capacity value exceeds the limit". |
| §4.5.4, §4.5.6 a field line that came with the 'N' bit set is forwarded as a literal with it set | MUST | covered | in heads and trailers, whether it came over QPACK or as a never-indexed literal of HPACK. `lib::proto::qpack::tests::a_field_that_no_table_may_hold_is_a_literal_that_says_so`, `lib::proto::h3::tests::a_response_head_passes_on_its_end_to_end_fields`, `lib::proto::h3::harness::tests::a_trailer_that_no_table_may_hold_stays_one_in_a_response` |
| §4.4.3 "An encoder that receives an Increment field equal to zero ... MUST treat this as a connection error of type QPACK_DECODER_STREAM_ERROR." | MUST | covered | any instruction but a Stream Cancellation closes the connection with QPACK_DECODER_STREAM_ERROR. Same test; h3spec: "MUST send QPACK_DECODER_STREAM_ERROR if Insert Count Increment is 0". |

## RFC 9000 and RFC 9001: QUIC as upstreamer configures it

Each core runs one quinn-proto endpoint per QUIC listener on its own `SO_REUSEPORT` UDP socket (`src/net/quic.rs`). Its transport settings are in `src/proto/h3.rs`, `transport`: `max_idle_timeout` is `timeouts.keepAlive`, and `initial_max_streams_bidi` is `limits.maxStreams`. `max_datagram_frame_size` is not sent, since nothing reads a DATAGRAM frame (RFC 9221 §3; `the_proxy_offers_no_datagrams`, tests/conformance_h3.rs). The rest are quinn's defaults.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §10.1 the connection "is silently closed ... when it remains idle for longer than the minimum of the max_idle_timeout value advertised by both endpoints" | MUST | covered | `a_connection_without_packets_closes_after_keep_alive`: with `keepAlive` 1 s, against quinn's client default of 30 s. The tasks that wait on the connection end with it: `a_connection_that_times_out_ends_its_tasks` (`src/net/quic/tests.rs`) |
| §4.6 "An endpoint MUST terminate a connection with an error of type STREAM_LIMIT_ERROR if a peer opens more streams than was permitted." | MUST | covered | h3spec: "MUST send STREAM_LIMIT_ERROR if a stream ID exceeds the limit" |
| §4.1 "A receiver MUST close the connection with an error of type FLOW_CONTROL_ERROR if the sender violates the advertised connection or stream data limits" | MUST | covered | h3spec: "MUST send FLOW_CONTROL_ERROR if a STREAM frame with a large offset is received" |
| §7.3, §7.4, §18.2 transport parameter validation | MUST | covered | h3spec: the eleven TRANSPORT_PARAMETER_ERROR cases |
| §12.4, §17.2, §17.3.1, §19 frame and packet validation | MUST | covered | h3spec: the FRAME_ENCODING_ERROR, PROTOCOL_VIOLATION and STREAM_STATE_ERROR cases, and "SHOULD send PROTOCOL_VIOLATION on an ACK for a packet never sent" |
| RFC 9001 §6, §8.1 TLS alerts: unexpected KeyUpdate, no common ALPN, EndOfEarlyData | MUST | covered | h3spec: the unexpected_message and no_application_protocol cases. After its handshake a connection keeps no TLS state, so any TLS message draws unexpected_message: a server that asks for no certificate has none to take (RFC 8446 §4.6). `a_session_lets_go_of_its_tls_state_after_the_handshake` (`src/net/quic/tls.rs`) |
| RFC 9001 §6.1 "An endpoint MUST NOT initiate a key update prior to having confirmed the handshake"; §6.2 on a peer's update, "The endpoint MUST update its send keys to the corresponding key phase in response" | MUST | covered | `a_connection_follows_its_clients_key_updates` (`src/net/quic/tests.rs`). quinn updates the 1-RTT keys only once the handshake is complete: the first time after a random 10 to 1000 packets, then short of each confidentiality limit. It follows a client's update in turn (quinn-proto `connection/packet_builder.rs`, `Connection::update_keys`). h3spec's client (quic 0.3.22) loses the proxy's update: from then on it protects every header with the mask of its last packet under the old AES-GCM keys, so the proxy reads nothing more from it. About one run in 180 of "MUST ignore a frame of unknown type, however long" draws an update before the client's request, so `tests/h3spec.rs` runs that case again, up to twice. |
| RFC 9001 §8.2 a ClientHello without the quic_transport_parameters extension: missing_extension | MUST | covered | h3spec: "MUST send missing_extension TLS alert if the quic_transport_parameters extension is not included" |
| RFC 9001 §8.2 the same, with only the draft codepoint (0xffa5) | MUST | deviation | rustls 0.23 reads transport parameters from the draft codepoint when the RFC one is absent, whatever the QUIC version (`server/hs.rs`). quinn validates them as usual, and nothing a client gains depends on the codepoint. h3spec: "MUST send missing_extension TLS alert if only the draft quic_transport_parameters extension (0xffa5) is included" (excluded in `tests/h3spec.rs`). |
| §8.1 "Prior to validating the client address, servers MUST NOT send more than three times as many bytes as the number of bytes they have received." | MUST | covered | quinn enforces it per path (`anti_amplification_blocked`, quinn-proto `connection/mod.rs`), and upstreamer does not turn it off. `an_address_not_validated_draws_three_times_what_it_sent_at_most` (tests/e2e_h3.rs): a certificate longer than three ClientHellos, and a client that nothing reaches. quinn starts a datagram while any of the budget is left and fills it (quinn-rs/quinn#1082), so the last datagram can end past three times by less than one datagram, which the test allows. |
| §8.1.2 address validation with Retry | MAY | deviation | upstreamer accepts every connection attempt without a Retry, which would cost every new connection a round trip. The amplification limit bounds what an unvalidated address draws. |
| §9.3 "If the recipient permits the migration, it MUST send subsequent packets to the new peer address and MUST initiate path validation"; §5.1 a connection ID keeps a change of address from delivering a connection's packets to the wrong endpoint | MUST | covered | quinn accepts migration and validates the new path. The kernel spreads a client's packets over the cores by 4-tuple, so after a migration or a NAT rebinding they may reach the socket of a core that does not have the connection. A connection ID names the core that issued it (`CoreCids`, `src/net/quic/steer.rs`), and a core's socket passes a packet with a short header to the core its ID names: `a_connection_outlives_the_changes_of_its_clients_address` (tests/e2e_h3.rs), `a_packet_goes_to_its_connections_core` (`src/net/quic/steer.rs`). Two limits remain. The ID has one byte for the core, so past 256 cores the endpoints keep quinn's IDs and such a connection stalls until its idle timeout. The IDs are keyed per process, so no process passes on a packet of another's connection. Until the new address is validated quinn answers there with one datagram (quinn-rs/quinn#1082 lets it be a full one, more than §8.1's three times a small packet). When that is lost the client has to send again to be found, and one that only receives stalls until its idle timeout. |
| §10.3 "An endpoint MAY send a Stateless Reset in response to receiving a packet that it cannot associate with an active connection." | MAY | covered | `a_packet_of_a_connection_the_proxy_closed_draws_a_stateless_reset` (tests/e2e_h3.rs): a client that missed the close ends its connection on the reset. A reset needs the connection ID to be one this process issued, so a packet of a connection from before a restart draws none, and its client waits for its idle timeout. |
| §10.3.1 "servers MUST NOT generate a stateless reset if a connection with the corresponding connection ID could be active on any endpoint using the same static key" | MUST | untested | each core's endpoint draws its own reset key (`Endpoint::new`, `src/net/quic.rs`) and answers no packet whose connection ID it did not issue (`CoreCids::validate`, `src/net/quic/steer.rs`). A packet of another core's connection goes to that core, so the reset for an ID comes from the one endpoint that would have its connection. |
| §14.3 path MTU discovery above the 1200 bytes of §14.1; §14.4, RFC 8899 §4.3 a path that stops carrying the size found | SHOULD | covered | quinn's discovery with its defaults: it probes up to 1452 bytes and falls back to 1200 when datagrams above that are lost in a row. `the_datagram_size_follows_what_the_path_carries` (tests/e2e_h3.rs): a megabyte each way once the path carries 1300 bytes at most. |

## 0-RTT: RFC 9001 §4.6, RFC 8470

QUIC accepts no 0-RTT. Two settings each ensure it. `base_server_config` (`src/tls/mod.rs`) sets `max_early_data_size` to 0 for TCP and QUIC alike, so no session ticket carries the early_data extension. And the tickets are stateless (`TicketKeys`, `NoServerSessionStorage`): rustls offers early data only with stateful resumption, to keep a ticket single-use (RFC 8446 §8.1). No request can arrive in early data, so none can be replayed.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9001 §4.6.1 0-RTT offered only through the early_data extension; "Servers MUST NOT send the early_data extension with a max_early_data_size field set to any value other than 0xffffffff." | MUST | covered | no ticket carries early_data. `a_resumed_connection_sends_no_early_data` resumes a session with a client that sends 0-RTT where a ticket allows it, shown against a quinn server that does, and gets a full handshake. It fails if QUIC tickets allow early data. h3spec: "MUST send PROTOCOL_VIOLATION if CRYPTO in 0-RTT is received" is pending: "0-RTT is not possible". |
| RFC 9001 §9.2 replay of 0-RTT data | n/a | not applicable | no 0-RTT is accepted |
| RFC 8470 §5.2 425 (Too Early) | MAY | not applicable | no request is processed from early data |
| RFC 8470 §5.1 "An intermediary MUST NOT remove this header field if it is present in a request." (Early-Data) | MUST | covered | `early_data_from_a_previous_hop_reaches_the_origin` |

## RFC 7838: Alt-Svc

`src/plan/compile.rs` builds `h3=":<port>"; ma=86400` for a TLS site with `http3` on, from its first listen address. `pipeline::finalize` (`src/pipeline.rs`) puts it on every response of the site that is not itself HTTP/3, before site headers, which can override it.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §3 syntax: `alt-value = alternative *( OWS ";" OWS parameter )`, the authority a quoted string with the host omitted | MUST | covered | `alt_svc_on_tls_responses_of_http3_sites_only` (tests/e2e_h3.rs) checks the exact field over HTTP/1.1; `alt_svc_advertises_h3_on_h1_and_h2_responses_of_http3_sites` (unit, `src/proto/h3.rs`) over h1 and h2 |
| §2.2 "each alternative service MUST have a freshness lifetime" | MUST | covered | `ma=86400`, the same tests |
| §3.1 `persist` | none | covered | absent, so a client drops the alternative when its network changes: the same tests check the exact value |
| which responses carry it | none | covered | h1 and h2 responses of a site with `http3` on; not HTTP/3 responses, nor a site with `http3` off: the same tests |
| §2.4 a client "MUST" treat a connection that does not negotiate the protocol as failed; 421 handling | MUST | not applicable | client requirements |

## RFC 9218: priorities

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| the Priority field and PRIORITY_UPDATE frames | none | not applicable | upstreamer reads neither: "Servers can ignore client priority signals and still successfully serve HTTP responses." The field is forwarded to origins like any other. PRIORITY_UPDATE (0xf0700, 0xf0701) is a frame of unknown type to the proxy, which discards it (RFC 9114 §9). |

## Running it

```
cargo test --test h3spec --test conformance_h3 --test e2e_h3
```

`tests/h3spec.rs` skips without h3spec unless `UPSTREAMER_REQUIRE_H3SPEC` is set, as the nix test check sets it on x86_64 Linux and arm64 macOS, the two systems h3spec releases are built for.
