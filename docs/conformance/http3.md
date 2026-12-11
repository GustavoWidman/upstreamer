# HTTP/3 conformance

What RFC 9114 (HTTP/3), RFC 9204 (QPACK), RFC 9000 and RFC 9001 (QUIC and its TLS), RFC 7838 (`Alt-Svc`), RFC 8470 (early data) and RFC 9218 (priorities) require of upstreamer as an HTTP/3 server, and what shows it holds.

upstreamer serves HTTP/3 with quinn 0.11 (QUIC), h3 0.0.8 (HTTP/3 framing and QPACK), h3-quinn between the two, and rustls (TLS 1.3). h3 and h3-quinn are vendored with the fixes `Cargo.toml` names (`vendor/h3`, `vendor/h3-quinn`), and quinn-proto builds from the commit of quinn's 0.11.x branch it names. `src/proto/h3.rs` turns a request head into the pipeline's exchange and writes the response, whose head `src/proto/qpack.rs` encodes. The QUIC transport settings come from `limits` and `timeouts` (`src/proto/h3.rs`, `transport`), and TLS from `src/tls/mod.rs`. A requirement h3 or quinn meets is listed all the same: it holds for upstreamer only as long as the dependency and upstreamer's configuration of it do.

Status:

- **covered**: upstreamer behaves as required, and the evidence names a test that drives the binary over a socket and fails if that breaks.
- **fixed**: upstreamer did not, and the pull request in the evidence makes it so, with a test that fails without the fix.
- **open**: upstreamer does not, and no pull request fixes it yet.
- **deviation**: upstreamer does otherwise on purpose; the evidence gives the reason.
- **untested**: upstreamer behaves as required by construction, shown in the code cited, and no test here drives it.
- **not applicable**: the requirement binds a role or a feature upstreamer does not have.

Tests named without a file are in `tests/conformance_h3.rs`. `h3spec:` names a case of [h3spec](https://github.com/kazu-yamamoto/h3spec) 0.1.15, which `tests/h3spec.rs` runs against the binary (#22): a listed case passes, unless the row says it is excluded there.

## RFC 9114: HTTP/3

### Malformed requests (§4.1.2, §4.2, §4.3, §4.4)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1.2 "Malformed requests or responses that are detected MUST be treated as a stream error of type H3_MESSAGE_ERROR." | MUST | fixed | #35: a malformed request is stopped and reset with H3_MESSAGE_ERROR, with no response. `malformed_requests_are_reset_with_h3_message_error` (tests/e2e_h3.rs) |
| §4.1.2 a request "is malformed if the value of the Content-Length header field does not equal the sum of the DATA frame lengths received" | MUST | fixed | #35: a body shorter or longer than its length, and a length with no body, are reset and never reach the origin. Same test. A body a route never reads is never counted. |
| §4.1.2 a content-length that is not a length, or two that disagree (RFC 9110 §8.6) | MUST | fixed | #35: `5x`, `+5`, and `5` with `6` are reset. Same test. |
| §4.2 "any message containing connection-specific fields MUST be treated as malformed" | MUST | fixed | #35: `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding` and `upgrade` are reset. Same test; h3spec: "MUST treat a request with connection as malformed" and its four siblings (excluded in #22 until #35). |
| §4.2 TE "MUST NOT contain any value other than "trailers"" | MUST | fixed | #35: `te: gzip` is reset, `te: trailers` is served. Same test; h3spec: "MUST treat a request with te as malformed", "MUST accept TE with trailers". |
| §4.2 "A request or response containing uppercase characters in field names MUST be treated as malformed." | MUST | covered | `malformed_pseudo_headers_and_names_reset_the_request` (h3 refuses the name) |
| §10.3 "Requests or responses containing invalid field names MUST be treated as malformed." | MUST | fixed | #128: the `http` crate takes `"` in a field name, which is no token character (RFC 9110 §5.1), so a field named `x-"` reached the routes and an HTTP/1.1 origin as sent. The driver resets a request with any field name that is not a token with H3_MESSAGE_ERROR. `a_field_name_that_is_no_token_resets_the_request` (tests/conformance_h3.rs) sends every byte that is no token character, and the empty name; the `h3_conn` fuzz target holds every accepted head to it. |
| §4.3.1 "All HTTP/3 requests MUST include exactly one value for the :method, :scheme, and :path pseudo-header fields" (a missing one) | MUST | covered | h3spec: "MUST send H3_MESSAGE_ERROR if mandatory pseudo-header fields are absent" |
| §4.3.1 the same, a repeated pseudo-header | MUST | fixed | #50: h3 0.0.8 kept the last value. The vendored h3 takes hyperium/h3#395 and resets the request with H3_MESSAGE_ERROR. `a_pseudo_header_repeated_or_after_a_field_resets_the_request` (tests/e2e_h3.rs); h3spec: "MUST send H3_MESSAGE_ERROR if a pseudo-header is duplicated". |
| §4.1.2, §4.3 "pseudo-header fields after fields" make a message malformed | MUST | fixed | #50: h3 0.0.8 did not check the order. The vendored h3 takes the check from hyperium/h3#359 and resets the request with H3_MESSAGE_ERROR. Same test; h3spec: "MUST send H3_MESSAGE_ERROR if pseudo-header fields exist after fields". |
| §4.3 prohibited pseudo-header fields make a message malformed | MUST | covered | h3spec: "MUST send H3_MESSAGE_ERROR if prohibited pseudo-header fields are present" |
| §4.3.1 :path "MUST NOT be empty for "http" or "https" URIs" | MUST | covered | `malformed_pseudo_headers_and_names_reset_the_request` |
| §4.3.1 :authority and Host: "If both fields are present, they MUST contain the same value." | MUST | covered | h3 resets a request whose two differ: `malformed_pseudo_headers_and_names_reset_the_request` |
| §4.4 "A CONNECT request that does not conform to these restrictions is malformed." (:scheme or :path present) | MUST | fixed | #35: such a CONNECT was routed as an ordinary request and forwarded to the origin. It is reset with H3_MESSAGE_ERROR. Same test as the first row. |
| §4.4 a well-formed CONNECT: the proxy opens no tunnel | n/a | fixed | [#85](https://github.com/GustavoWidman/upstreamer/pull/85): it drew 400, a client error, because it has no path. No tunnel is served, so it is answered 501 (RFC 9110 §9.1, §15.6.2), as on HTTP/1.1 and HTTP/2. `a_connect_request_is_not_implemented` |
| §4.2.2 "A server that receives a larger field section than it is willing to handle can send an HTTP 431" | none | fixed | #39: past 24,576 fields h3 panicked building its header map, which aborts the release binary, and `limits.maxHeadBytes` above 768 KiB let a 25 KB head reach that. The limit over HTTP/3 is at most 768 KiB, and h3 answers 431. `a_head_of_more_fields_than_a_header_map_holds_is_refused` (tests/e2e_h3.rs). More fields than `limits.maxHeaderFields` draw 431: `a_head_with_too_many_fields_is_refused` (tests/e2e_h3.rs). |

### Request and response streams (§4.1)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1 "The error code H3_NO_ERROR SHOULD be used when requesting that the client stop sending on the request stream." | SHOULD | fixed | #44: a route that answered before reading the body stopped the stream with code 0 when it was dropped, not with H3_NO_ERROR. A client treats an unknown code as H3_NO_ERROR (§8.1), so the response was not lost. `a_response_sent_before_the_end_of_a_body_stops_it_with_h3_no_error` (tests/e2e_h3.rs) |
| §4.1 a server MAY "abort reading the request stream, send a complete response, and cleanly close the sending part of the stream" without a stop that aborts the process | MAY | covered | `a_body_left_unread_while_more_is_coming_leaves_the_core_serving` (tests/e2e_h3.rs, the vendored hyperium/h3#331 fix) |
| §4.1 "After sending a final response, the server MUST close the stream for sending." | MUST | covered | every response is read to its end: `a_megabyte_streams_both_ways_with_and_without_a_length` (tests/e2e_h3.rs) |
| §4.1.2 a response without content can carry its Content-Length | n/a | covered | HEAD keeps the origin's length: `curl_gets_and_moves_a_megabyte_both_ways_over_h3` (tests/e2e_h3.rs, needs curl with HTTP/3) |
| §4.2 "An endpoint MUST NOT generate an HTTP/3 field section containing connection-specific fields"; "An intermediary transforming an HTTP/1.x message to HTTP/3 MUST remove connection-specific header fields" | MUST | covered | `connection_specific_fields_of_an_origin_stay_off_h3_responses`, which also shows response names lowercase |

### Connection shutdown (§5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §5 "the terminating endpoint SHOULD first send a GOAWAY frame"; §5.2 graceful shutdown by GOAWAY | SHOULD | covered | on SIGTERM: `drain_sends_goaway_and_finishes_open_requests` (tests/e2e_h3.rs), `sigterm_finishes_requests_in_flight_on_every_protocol_and_exits_0` (tests/lifecycle.rs). On handover to a new process: `requests_in_flight_finish_on_the_old_process_while_the_new_one_serves` (tests/e2e_upgrade.rs). |
| §5.2 requests below the GOAWAY identifier are processed; those at or above it are not | MUST | covered | `drain_sends_goaway_and_finishes_open_requests`: the request in flight finishes, a later one is refused, and the connection closes with H3_NO_ERROR. |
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
| §6.2.2 "if a server receives a client-initiated push stream, this MUST be treated as a connection error of type H3_STREAM_CREATION_ERROR" | MUST | fixed | #51: h3 0.0.8 dropped the stream and went on. The connection is closed with H3_STREAM_CREATION_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_STREAM_CREATION_ERROR if a client opens a push stream". |
| §4.6 server push | MAY | not applicable | upstreamer never pushes: it sends no PUSH_PROMISE. |

### Frames (§7)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.1 "Receipt of an invalid sequence of frames MUST be treated as a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if DATA is received before HEADERS" |
| §7.1 "When a stream terminates cleanly, if the last frame on the stream was truncated, this MUST be treated as a connection error of type H3_FRAME_ERROR." | MUST | fixed | #49: h3 0.0.8 read a DATA frame cut short by FIN as the end of the body (hyperium/h3#386), so a request without a content-length was forwarded short, chunked, as complete. The connection is closed with H3_FRAME_ERROR. `a_data_frame_cut_short_by_the_end_of_the_stream_closes_with_h3_frame_error` (tests/e2e_h3.rs) |
| §7.1 a frame payload "that terminates before the end of the identified fields MUST be treated as a connection error of type H3_FRAME_ERROR" | MUST | fixed | #52: a SETTINGS frame cut mid-parameter closed the connection with H3_SETTINGS_ERROR. It closes with H3_FRAME_ERROR. `a_frame_cut_inside_its_fields_or_on_the_wrong_stream_closes_with_its_code` (tests/e2e_h3.rs); h3spec: "MUST send H3_FRAME_ERROR if a SETTINGS frame stops mid-parameter". |
| §7.1 a payload "that contains additional bytes after the identified fields" (the same error) | MUST | fixed | #51: h3 0.0.8 ignored octets after MAX_PUSH_ID's push ID. The vendored h3 takes hyperium/h3#393: bytes after the identifier of CANCEL_PUSH, GOAWAY or MAX_PUSH_ID close the connection with H3_FRAME_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_FRAME_ERROR if MAX_PUSH_ID has octets after its push ID". |
| §7.2.1, §7.2.2 DATA or HEADERS on the control stream: H3_FRAME_UNEXPECTED | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if a DATA frame is received on a control stream" and the HEADERS case |
| §7.2.3 "Receiving a CANCEL_PUSH frame on a stream other than the control stream MUST be treated as a connection error of type H3_FRAME_UNEXPECTED." | MUST | fixed | #52: h3 0.0.8 parsed the frame before it looked at the stream, and closed the connection with H3_FRAME_ERROR when its payload was malformed. A request stream refuses CANCEL_PUSH, SETTINGS, GOAWAY and MAX_PUSH_ID by their type, with H3_FRAME_UNEXPECTED. Same test; h3spec: "MUST send H3_FRAME_UNEXPECTED if CANCEL_PUSH is received in a request stream". |
| §7.2.3 a CANCEL_PUSH naming a push ID above the maximum: H3_ID_ERROR | MUST | fixed | #51: h3 0.0.8 ignored CANCEL_PUSH. The server promises no push, so any CANCEL_PUSH closes the connection with H3_ID_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_ID_ERROR if CANCEL_PUSH names a push ID not allowed". |
| §7.2.4 "If an endpoint receives a second SETTINGS frame on the control stream, the endpoint MUST respond with a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if a second SETTINGS frame is received" |
| §7.2.4.1 reserved HTTP/2 settings "MUST NOT be sent, and their receipt MUST be treated as a connection error of type H3_SETTINGS_ERROR" | MUST | covered | h3spec: "MUST send H3_SETTINGS_ERROR if HTTP/2 settings are included", "MUST NOT stop reading settings at a reserved identifier" |
| §7.2.4 "A receiver MAY treat the presence of duplicate setting identifiers as a connection error of type H3_SETTINGS_ERROR." | MAY | deviation | h3 0.0.8 takes the last value, which the MAY allows. h3spec: "treats a repeated setting identifier as an error whatever its value" (excluded in #22). |
| §6.2.1, §7.2.2, §7.2.4, §7.2.5 a frame its stream may not carry, declared longer than the stream holds | MUST | fixed | #80: it closed the connection with H3_EXCESSIVE_LOAD; it now closes it with the code it gets within the limit, H3_FRAME_UNEXPECTED, or H3_MISSING_SETTINGS ahead of the control stream's SETTINGS. `a_frame_out_of_place_is_refused_for_its_type_however_long` |
| §7.2.5 "A server MUST treat the receipt of a PUSH_PROMISE frame as a connection error of type H3_FRAME_UNEXPECTED." | MUST | covered | h3spec: "MUST send H3_FRAME_UNEXPECTED if PUSH_PROMISE is received" |
| §7.2.7 "receipt of a MAX_PUSH_ID frame that contains a smaller value than previously received MUST be treated as a connection error of type H3_ID_ERROR" | MUST | fixed | #51: h3 0.0.8 ignored MAX_PUSH_ID. A lower one than before closes the connection with H3_ID_ERROR. `push_the_proxy_never_offered_closes_the_connection` (tests/e2e_h3.rs); h3spec: "MUST send H3_ID_ERROR if MAX_PUSH_ID goes down". |
| §7.2.8 HTTP/2 frame types "MUST NOT be sent, and their receipt MUST be treated as a connection error of type H3_FRAME_UNEXPECTED" | MUST | covered | `an_http2_frame_type_closes_the_connection_with_h3_frame_unexpected` |
| §7.2.8, §9 reserved and unknown frame types: "Endpoints MUST NOT consider these frames to have any meaning upon receipt." | MUST | covered | h3spec: "MUST ignore a frame of unknown type, however long", run again when h3spec's client loses a key update (RFC 9001 §6.2 below). A long one is discarded as it arrives (#48): `a_long_unknown_frame_on_the_control_stream_is_skipped_unbuffered`, `a_long_unknown_frame_on_a_request_stream_is_skipped_unbuffered` (tests/e2e_h3.rs). |

### Limits (§10.5)

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §10.5 "Implementations SHOULD track the use of these features and set limits on their use." Frames other than DATA | SHOULD | fixed | #48: h3 0.0.8 held such a frame whole before it decoded it, and each read handed the client more flow-control credit, so a HEADERS frame declared 2^40 bytes long, or a reserved frame on the control stream, had the proxy keep everything sent on it. The vendored h3 takes hyperium/h3#366 and judges a frame from its declared length: a request's HEADERS frame longer than the field section limit draws 431 unread, a frame the control stream carries longer than 1 MiB closes the connection with H3_EXCESSIVE_LOAD, and an unknown frame is discarded as it arrives. #80: a frame that arrives in pieces was held as the packets they came in, so 128 heads of 32 KiB fed half their bytes one per packet grew the proxy by 43 MiB on Linux, 21 times what was sent; it is copied out of them as it arrives, and the same heads grow the proxy by 4.1 MiB, the 4 MiB that 128 heads of 32 KiB come to. `a_head_frame_longer_than_any_head_is_refused_unread`, `a_head_frame_longer_than_max_head_bytes_draws_431_before_its_payload`, `heads_sent_a_byte_at_a_time_cost_what_arrived_and_end_at_the_header_timeout` and the two unknown-frame tests (tests/e2e_h3.rs); h3spec: "MUST NOT buffer an over-long frame on a control stream". |
| §10.5 the same, request data held per connection | SHOULD | deviation | quinn's default flow control holds up to 1.25 MB per stream with no connection-wide bound. With `limits.maxStreams` at 128, a connection whose bodies wait on a slow origin can hold 160 MB, where h2 holds at most 4 MiB. A connection-wide window would also cap one connection's upload rate, and quinn's defaults are kept until that is measured. |
| §10.5 the same, a request head that never completes | SHOULD | fixed | #80: nothing ended the wait for a request head, so a client kept a partial head, and what it holds, for the life of the connection. A head that has not arrived whole within `timeouts.header` of its stream's opening is answered 408, as on h1, and the client asked to stop sending with H3_NO_ERROR (§4.1); the connection goes on. [#86](https://github.com/GustavoWidman/upstreamer/pull/86): the receive half kept what arrived of the head until the 408 was written, which a client that gives the stream no flow-control credit holds back for the life of the connection. It is released when the 408 is decided. `heads_sent_a_byte_at_a_time_cost_what_arrived_and_end_at_the_header_timeout`, `a_head_answered_408_is_released_while_the_client_holds_the_408_back` (tests/e2e_h3.rs) |
| §10.5 the same, a response its client does not take | SHOULD | fixed | [#121](https://github.com/GustavoWidman/upstreamer/pull/121): a response chunk waited for the stream's flow-control credit without a bound, so a client that reads nothing of a response larger than its stream window, and keeps the connection from idling out with PINGs, held the response and a proxied response's origin connection for the life of the connection, on up to `limits.maxStreams` streams (the slow read, CWE-400). The head and each chunk of a response have `timeouts.keepAlive` to be taken by the stream; past it the stream is reset with H3_INTERNAL_ERROR and the connection goes on. A chunk is at most 64 KiB from a file or an origin, so a client whose window is full has to take that much per `keepAlive`. `a_stream_whose_client_takes_nothing_is_reset_after_keep_alive` (tests/conformance_h3.rs) |
| §10.5 a field section's decoded size | SHOULD | covered | `limits.maxHeadBytes`, at most 768 KiB, bounds what h3 decodes: `a_head_of_more_fields_than_a_header_map_holds_is_refused` (tests/e2e_h3.rs, #39) |

## RFC 9204: QPACK

h3 0.0.8 decodes without a dynamic table. It sends neither `SETTINGS_QPACK_MAX_TABLE_CAPACITY` nor `SETTINGS_QPACK_BLOCKED_STREAMS`, so both are 0. Responses are encoded from the static table and literals: the heads upstreamer answers with by `src/proto/qpack.rs`, the ones h3 answers itself (431 for a field section over the limit) by h3.

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §2.2.3 a reference to a dynamic table entry that is not there "MUST treat this as a connection error of type QPACK_DECOMPRESSION_FAILED" | MUST | covered | h3spec: "MUST send QPACK_DECOMPRESSION_FAILED if a field line references a dynamic table entry that is not there" |
| §2.1.2 blocked streams beyond `SETTINGS_QPACK_BLOCKED_STREAMS` (0) | MUST | covered | any Required Insert Count above 0 draws QPACK_DECOMPRESSION_FAILED: same case |
| §3.1, §4.1.2 an invalid static index, a field line cut short, a badly padded Huffman string | MUST | covered | h3spec: the three QPACK_DECOMPRESSION_FAILED cases |
| §4.2 "Receipt of a second instance of either stream type MUST be treated as a connection error of type H3_STREAM_CREATION_ERROR." | MUST | covered | h3spec: "MUST send H3_STREAM_CREATION_ERROR if a second encoder stream is opened", and the decoder case |
| §4.2 "Closure of either unidirectional stream type MUST be treated as a connection error of type H3_CLOSED_CRITICAL_STREAM." | MUST | fixed | #55: h3 0.0.8 never read the client's encoder and decoder streams, so it never saw them end. Both are read as their data comes, and the end of either closes the connection with H3_CLOSED_CRITICAL_STREAM. `a_qpack_stream_that_ends_or_carries_a_refused_instruction_closes_the_connection` (tests/e2e_h3.rs); h3spec: the three H3_CLOSED_CRITICAL_STREAM cases for QPACK streams. |
| §4.3.1 "The decoder MUST treat a new dynamic table capacity value that exceeds this limit as a connection error of type QPACK_ENCODER_STREAM_ERROR." | MUST | fixed | #55: h3 0.0.8 never read the encoder stream. With a table capacity of 0, any instruction but a capacity of 0 closes the connection with QPACK_ENCODER_STREAM_ERROR. Same test; h3spec: "MUST send QPACK_ENCODER_STREAM_ERROR if a new dynamic table capacity value exceeds the limit". |
| §4.4.3 "An encoder that receives an Increment field equal to zero ... MUST treat this as a connection error of type QPACK_DECODER_STREAM_ERROR." | MUST | fixed | #55: h3 0.0.8 never read the decoder stream. Any instruction but a Stream Cancellation closes the connection with QPACK_DECODER_STREAM_ERROR. Same test; h3spec: "MUST send QPACK_DECODER_STREAM_ERROR if Insert Count Increment is 0". |

## RFC 9000 and RFC 9001: QUIC as upstreamer configures it

Each core runs one quinn endpoint per QUIC listener on its own `SO_REUSEPORT` UDP socket (`src/net/listen.rs`). Its transport settings: `max_idle_timeout` is `timeouts.keepAlive`, `initial_max_streams_bidi` is `limits.maxStreams`, and the rest are quinn's defaults (`src/proto/h3.rs`, `transport`).

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §10.1 the connection "is silently closed ... when it remains idle for longer than the minimum of the max_idle_timeout value advertised by both endpoints" | MUST | covered | `a_connection_without_packets_closes_after_keep_alive`: with `keepAlive` 1 s, against quinn's client default of 30 s |
| §4.6 "An endpoint MUST terminate a connection with an error of type STREAM_LIMIT_ERROR if a peer opens more streams than was permitted." | MUST | covered | h3spec: "MUST send STREAM_LIMIT_ERROR if a stream ID exceeds the limit" |
| §4.1 "A receiver MUST close the connection with an error of type FLOW_CONTROL_ERROR if the sender violates the advertised connection or stream data limits" | MUST | covered | h3spec: "MUST send FLOW_CONTROL_ERROR if a STREAM frame with a large offset is received" |
| §7.3, §7.4, §18.2 transport parameter validation | MUST | covered | h3spec: the eleven TRANSPORT_PARAMETER_ERROR cases |
| §12.4, §17.2, §17.3.1, §19 frame and packet validation | MUST | covered | h3spec: the FRAME_ENCODING_ERROR, PROTOCOL_VIOLATION and STREAM_STATE_ERROR cases, and "SHOULD send PROTOCOL_VIOLATION on an ACK for a packet never sent" |
| RFC 9001 §6, §8.1 TLS alerts: unexpected KeyUpdate, no common ALPN, EndOfEarlyData | MUST | covered | h3spec: the unexpected_message and no_application_protocol cases |
| RFC 9001 §6.1 "An endpoint MUST NOT initiate a key update prior to having confirmed the handshake"; §6.2 on a peer's update, "The endpoint MUST update its send keys to the corresponding key phase in response" | MUST | untested | quinn updates the 1-RTT keys only once the handshake is complete: the first time after a random 10 to 1000 packets, then short of each confidentiality limit. It follows a client's update in turn (quinn-proto `connection/packet_builder.rs`, `Connection::update_keys`). h3spec's client (quic 0.3.22) loses the proxy's update: from then on it protects every header with the mask of its last packet under the old AES-GCM keys, so the proxy reads nothing more from it. About one run in 180 of "MUST ignore a frame of unknown type, however long" draws an update before the client's request, so `tests/h3spec.rs` runs that case again, up to twice. |
| RFC 9001 §8.2 a ClientHello without the quic_transport_parameters extension: missing_extension | MUST | covered | h3spec: "MUST send missing_extension TLS alert if the quic_transport_parameters extension is not included" |
| RFC 9001 §8.2 the same, with only the draft codepoint (0xffa5) | MUST | deviation | rustls 0.23 reads transport parameters from the draft codepoint when the RFC one is absent, whatever the QUIC version (`server/hs.rs`). quinn validates them as usual, and nothing a client gains depends on the codepoint. h3spec: "MUST send missing_extension TLS alert if only the draft quic_transport_parameters extension (0xffa5) is included" (excluded in #22). |
| §8.1 "Prior to validating the client address, servers MUST NOT send more than three times as many bytes as the number of bytes they have received." | MUST | covered | quinn enforces it per path (`anti_amplification_blocked`, quinn-proto `connection/mod.rs`), and upstreamer does not turn it off. `an_address_not_validated_draws_three_times_what_it_sent_at_most` (tests/e2e_h3.rs): a certificate longer than three ClientHellos, and a client that nothing reaches. |
| §8.1.2 address validation with Retry | MAY | deviation | upstreamer accepts every connection attempt without a Retry, which would cost every new connection a round trip. The amplification limit bounds what an unvalidated address draws. |
| §9.3 "If the recipient permits the migration, it MUST send subsequent packets to the new peer address and MUST initiate path validation"; §5.1 a connection ID keeps a change of address from delivering a connection's packets to the wrong endpoint | MUST | covered | quinn accepts migration and validates the new path. The kernel spreads a client's packets over the cores by 4-tuple, so after a migration or a NAT rebinding they may reach the socket of a core that does not have the connection. A connection ID names the core that issued it (`CoreCids`, `src/net/quic.rs`), and a core's socket passes a packet with a short header to the core its ID names: `a_connection_outlives_the_changes_of_its_clients_address` (tests/e2e_h3.rs), `a_packet_comes_out_of_the_socket_of_its_connections_core` (`src/net/quic.rs`). Two limits: the ID has one byte for the core, so past 256 cores the endpoints keep quinn's IDs and such a connection stalls until its idle timeout; and the IDs are keyed per process, so no process passes on a packet of another's connection. Until the new address is validated quinn answers there with one datagram (quinn-rs/quinn#1082 lets it be a full one, more than §8.1's three times a small packet), and when that is lost the client has to send again to be found: one that only receives stalls until its idle timeout. |
| §10.3 "An endpoint MAY send a Stateless Reset in response to receiving a packet that it cannot associate with an active connection." | MAY | covered | `a_packet_of_a_connection_the_proxy_closed_draws_a_stateless_reset` (tests/e2e_h3.rs): a client that missed the close ends its connection on the reset. A reset needs the connection ID to be one this process issued, so a packet of a connection from before a restart draws none, and its client waits for its idle timeout. |
| §10.3.1 "servers MUST NOT generate a stateless reset if a connection with the corresponding connection ID could be active on any endpoint using the same static key" | MUST | untested | each core's endpoint draws its own reset key (`quic_endpoint`, `src/net/listen.rs`) and answers no packet whose connection ID it did not issue (`CoreCids::validate`, `src/net/quic.rs`). A packet of another core's connection goes to that core, so the reset for an ID comes from the one endpoint that would have its connection. |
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
| the Priority field and PRIORITY_UPDATE frames | none | not applicable | upstreamer reads neither: "Servers can ignore client priority signals and still successfully serve HTTP responses." The field is forwarded to origins like any other. h3 0.0.8 does not know PRIORITY_UPDATE (0xf0700, 0xf0701), so it ignores the frame as an unknown type (RFC 9114 §9). |

## Running it

```
cargo test --test h3spec --test conformance_h3 --test e2e_h3
```

`tests/h3spec.rs` skips without h3spec unless `UPSTREAMER_REQUIRE_H3SPEC` is set, as the nix test check sets it on x86_64 Linux and arm64 macOS, the two systems h3spec releases are built for.
