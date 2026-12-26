# HTTP/1.1 conformance: the server

Every requirement of RFC 9112 that applies to upstreamer as an HTTP/1.1 server, and the rules of
RFC 9110 that govern message framing (§5.4 to §5.6 on fields, §6 on the message, §8.6
Content-Length, §9.3.2 HEAD, §9.3.6 CONNECT, §10.1.1 Expect, §15.2 1xx, §15.3.5 204, §15.4.5
304). Requirements on clients appear only where upstreamer is the client, writing requests to
origins through the same codec.

## Reading the table

- **Level** is the requirement's keyword: MUST (MUST NOT included), SHOULD (SHOULD NOT,
  RECOMMENDED), MAY. *grammar* marks syntax the RFC states as ABNF or prose without a
  keyword, kept because a server that got it wrong would frame messages differently from its
  peers.
- **Status**: *covered* means a test holds the behavior today; *fixed* means a pull request
  changes the behavior to conform and adds the test that fails without it; *deviation* means
  the server deliberately does otherwise, for the reason given; *n/a* means the requirement
  does not bind this server, for the reason given. For a MAY, the row records which way the
  server goes and the test that keeps it there.
- **Evidence** names the test that fails if the behavior breaks:
  - `conformance_h1::…` in `tests/conformance_h1.rs` and `e2e_proxy::…` in
    `tests/e2e_proxy.rs` drive the real binary over a socket.
  - `codec::…` and `server::…` are the unit tests of `src/proto/h1/codec.rs` and
    `src/proto/h1/server.rs`, which drive the codec and the connection driver through their
    entry points.
  - *malformed: case* is a case of `conformance_h1::malformed_and_ambiguous_heads_get_400_and_a_close`,
    which sends each head on a fresh connection and requires a 400, `connection: close`, a
    `date` and the close, with nothing reaching the origin.

Refusals of a request head all go through one path (`answer_bad` in `server.rs`): the status,
`content-length: 0`, `date`, `connection: close`, then a half-close that reads and drops what
the client still sends for two seconds, so the response is not lost to a reset (RFC 9112 §9.6).

## RFC 9112

### §2 Message

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §2.2 "A recipient MUST parse an HTTP message as a sequence of octets in an encoding that is a superset of US-ASCII." | MUST | covered | `codec::upstream_requests_round_trip` (values with obs-text round-trip byte for byte) |
| §2.2 "a recipient MAY recognize a single LF as a line terminator" | MAY | deviation | Refused with 400: an origin or a cache on the path may split lines differently. *malformed: bare LF line ends*, *bare LF after a field*; `codec::smuggling_corpus_is_refused` |
| §2.2 "A sender MUST NOT generate a bare CR … within any protocol elements other than the content." | MUST | covered | The writers drop a field whose value holds CR, LF or NUL: `codec::response_heads_on_the_wire`, `codec::a_rewritten_query_cannot_inject_into_the_request_line` |
| §2.2 "A recipient of such a bare CR MUST consider that element to be invalid or replace each bare CR with SP" | MUST | covered | Invalid, 400. *malformed: bare CR in a value*; in chunk framing `codec::chunked_smuggling_corpus_is_refused` |
| §2.2 "a server that is expecting to receive and parse a request-line SHOULD ignore at least one empty line (CRLF) received prior to the request-line." | SHOULD | covered | `conformance_h1::empty_lines_before_a_request_are_ignored`, `codec::empty_lines_before_the_request_line_are_ignored` |
| §2.2 "A recipient that receives whitespace between the start-line and the first header field MUST either reject the message as invalid or consume each whitespace-preceded line" | MUST | covered | Rejected. *malformed: whitespace before the first field* |
| §2.2 "the server SHOULD respond with a 400 (Bad Request) response and close the connection" (octets that do not match the grammar) | SHOULD | covered (head), fixed (body) | Heads: the whole *malformed* table. A chunked body whose framing breaks after the head was accepted closed the connection without a response: [#31](https://github.com/GustavoWidman/upstreamer/pull/31), `e2e_proxy::a_request_body_with_broken_chunk_framing_gets_400` |
| §2.3 HTTP-version is case-sensitive `"HTTP/" DIGIT "." DIGIT` | grammar | covered | *malformed: version in lower case*, *version without a minor* |
| §2.3 "Intermediaries … MUST send their own HTTP-version in forwarded messages" | MUST | covered | Requests go upstream as HTTP/1.1, responses go out as HTTP/1.1: `codec::upstream_request_heads_on_the_wire`, `codec::http10_requests_get_a_host_upstream`, `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §2.3 "A server MAY send an HTTP/1.0 response to an HTTP/1.1 request …"; such downgrades "SHOULD NOT be performed unless triggered by specific client attributes" | MAY, SHOULD | covered | Never downgrades: `codec::http10_clients_get_no_chunked_framing` writes `HTTP/1.1` for an HTTP/1.0 client |

### §3 Request line

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §3 "recipients MAY instead parse on whitespace-delimited word boundaries" | MAY | deviation | Exactly one SP between the parts, as the grammar says; anything else is 400 so no two parsers on the path read different targets. *malformed: two spaces in the request line*, *space after the version* |
| §3 "A server that receives a method longer than any that it implements SHOULD respond with a 501" | SHOULD | fixed | 431 before. [#26](https://github.com/GustavoWidman/upstreamer/pull/26), `codec::head_size_and_field_count_limits` |
| §3 "A server that receives a request-target longer than any URI it wishes to parse MUST respond with a 414 (URI Too Long)" | MUST | fixed | 431 before. [#26](https://github.com/GustavoWidman/upstreamer/pull/26), `codec::head_size_and_field_count_limits`. The limit is `limits.maxHeadBytes` |
| §3 "It is RECOMMENDED that all HTTP senders and recipients support, at a minimum, request-line lengths of 8000 octets." | SHOULD | covered | Default `maxHeadBytes` is 32 KiB. `conformance_h1::an_8000_octet_request_line_is_served` |
| §3 "Recipients of an invalid request-line SHOULD respond with either a 400 (Bad Request) error or a 301" | SHOULD | covered | 400. *malformed: two spaces in the request line*, *space after the version*, *space in the target*; `codec::smuggling_corpus_is_refused` |
| §3.2.1 origin-form is `absolute-path [ "?" query ]`, §3.2.2 absolute-form is `absolute-URI`: neither has a fragment (RFC 3986 §3.5: "the fragment identifier is not used in the scheme-specific processing of a URI") | grammar | fixed | A raw `#` was kept as a byte of the path: routed with it, and forwarded to an origin that may cut the target there, so `/admin#/../public/x` matched a route for `/public/` and reached such an origin as `/admin` (the class of CVE-2023-45539). Refused with 400: [#106](https://github.com/GustavoWidman/upstreamer/pull/106). *malformed: fragment in the path*, *fragment that hides a dot segment*, *fragment in the query*, *fragment after an authority*; `codec::targets_that_are_not_clean_paths` (`%23` stays a byte of the path) |
| §3 "A recipient SHOULD NOT attempt to autocorrect and then process the request without a redirect" | SHOULD | fixed | `GET *` was served as `GET /`. [#30](https://github.com/GustavoWidman/upstreamer/pull/30), `codec::the_asterisk_form_is_a_server_wide_options` |
| §3.2 "A server MUST respond with a 400 (Bad Request) status code to any HTTP/1.1 request message that lacks a Host header field and to any request message that contains more than one Host header field line or a Host header field with an invalid field value." | MUST | covered | *malformed: HTTP/1.1 without Host*, *two Hosts*, *two Hosts in HTTP/1.0*, *Host with a space*, *Host with a path*, *Host with userinfo*, *Host with a port that is no number*, *Host with a list*, *Host with text after an address*; `codec::host_rules` |
| §3.2 Host is optional in HTTP/1.0 and may be empty | grammar | covered | `conformance_h1::host_may_be_absent_in_http_1_0_and_empty` |
| §3.2 "a client MUST send a Host header field … in all HTTP/1.1 request messages"; with no authority, "a Host header field with an empty field value" (upstreamer as the client of an origin) | MUST | covered | `codec::http10_requests_get_a_host_upstream` (an HTTP/1.0 request without Host goes upstream with `host: `) |
| §3.2.1 "a client MUST send only the absolute path and query components of the target URI"; "If the target URI's path component is empty, the client MUST send "/"" (upstream) | MUST | covered | `codec::an_absolute_form_target_names_the_host`; `conformance_h1::an_absolute_form_target_replaces_host` (empty path sent as `/`) |
| §3.2.2 "When a proxy receives a request with an absolute-form of request-target, the proxy MUST ignore the received Host header field … and instead replace it with the host information of the request-target"; "A proxy that forwards such a request MUST generate a new Host field value based on the received request-target" | MUST | covered | `conformance_h1::an_absolute_form_target_replaces_host` (routed and forwarded by the target's authority), `codec::an_absolute_form_target_names_the_host` |
| §3.2.2 "When an origin server receives a request with an absolute-form of request-target, the origin server MUST ignore the received Host header field" | MUST | covered | Same tests: local routes are chosen by the target's authority |
| §3.2.2 "A server MUST accept the absolute-form in requests" | MUST | covered | `conformance_h1::an_absolute_form_target_replaces_host` (`http` and `https`) |
| RFC 9110 §4.2.4: a recipient "SHOULD parse for userinfo and treat its presence as an error" | SHOULD | covered | *malformed: absolute-form with userinfo* |
| §3.2.3 authority-form is only for CONNECT | grammar | fixed | No tunnel is served: CONNECT in any form is refused with 501 (see RFC 9110 §9.3.6 below). [#27](https://github.com/GustavoWidman/upstreamer/pull/27) |
| §3.2.4 the asterisk-form "is only used for a server-wide OPTIONS request" | grammar | fixed | `GET *` is 400. [#30](https://github.com/GustavoWidman/upstreamer/pull/30), `codec::the_asterisk_form_is_a_server_wide_options` |
| §3.2.4 "If a proxy receives an OPTIONS request with an absolute-form of request-target in which the URI has an empty path and no query component, then the last proxy on the request chain MUST send a request-target of "*"" | MUST | fixed | It sent `OPTIONS /`, for `OPTIONS *` too. [#30](https://github.com/GustavoWidman/upstreamer/pull/30), `codec::the_asterisk_form_is_a_server_wide_options` |
| §3.3 "A server that can uniquely identify an authority from the request context MAY use that identity as a default" | MAY | covered | An HTTP/1.0 request without Host is routed to the listener's wildcard site: `conformance_h1::host_may_be_absent_in_http_1_0_and_empty` |

### §4 Status line

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4 "A server MUST send the space that separates the status-code from the reason-phrase even when the reason-phrase is absent" | MUST | covered | `codec::statuses_without_content_get_no_framing` (`HTTP/1.1 599 \r\n`) |
| §4 recipients "MAY instead parse on whitespace-delimited word boundaries" (an origin's status line) | MAY | deviation | Origin status lines are parsed by the grammar; a malformed one is a 502. `codec::response_smuggling_corpus_is_refused` |

### §5 Field syntax

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §5.1 "A server MUST reject, with a response status code of 400 (Bad Request), any received request message that contains whitespace between a header field name and colon." | MUST | covered | *malformed: space before a colon*, *tab before a colon*; `codec::smuggling_corpus_is_refused` |
| §5.1 "A proxy MUST remove any such whitespace from a response message before forwarding the message downstream." | MUST | covered | Such a response is refused (502), so it is never forwarded: `codec::response_smuggling_corpus_is_refused` |
| §5.1 field-name is a token (RFC 9110 §5.1); an empty or non-token name | grammar | covered | *malformed: empty field name*, *separator in a field name* |
| §5.1 OWS around a field value is not part of it | grammar | covered | `codec::request_line_fields_and_head_length` |
| §5.2 "A sender MUST NOT generate a message that includes line folding" | MUST | covered | One line per field, values with CR or LF dropped: `codec::response_heads_on_the_wire`, `codec::upstream_requests_round_trip` |
| §5.2 "A server that receives an obs-fold in a request message … MUST either reject the message by sending a 400 (Bad Request) … or replace each received obs-fold with one or more SP octets" | MUST | covered | Rejected. *malformed: obs-fold*, *obs-fold with a tab*; `codec::smuggling_corpus_is_refused` |
| §5.2 "A proxy or gateway that receives an obs-fold in a response message … MUST either discard the message and replace it with a 502 (Bad Gateway) response … or replace each received obs-fold" | MUST | covered | Discarded, 502: `codec::response_smuggling_corpus_is_refused` |
| RFC 9110 §5.4 "A server that receives a request header field line, field value, or set of fields larger than it wishes to process MUST respond with an appropriate 4xx (Client Error) status code." | MUST | covered | 431, for a long field or too many: `e2e_proxy::an_oversized_head_gets_431`, `codec::head_size_and_field_count_limits` |
| RFC 9110 §5.5 "a recipient of CR, LF, or NUL within a field value MUST either reject the message or replace each of those characters with SP" | MUST | covered | Rejected. *malformed: NUL in a value*, *bare CR in a value*; `codec::smuggling_corpus_is_refused` |
| RFC 9110 §5.5 other CTL characters: "recipients MAY retain such characters for the sake of robustness when they appear within a safe context" | MAY | covered | Not retained: refused with 400. *malformed: control byte in a value*, *DEL in a value* |
| RFC 9110 §5.6.1.2 "A recipient MUST parse and ignore a reasonable number of empty list elements" | MUST | covered | `codec::transfer_encoding_framing` (`chunked ,`). Content-Length is `1*DIGIT`, not a list: `5,` is refused (`codec::invalid_content_lengths_are_rejected`) |

### §6 Message body

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6 framing is independent of the method: a GET with Content-Length has a body | grammar | covered | `conformance_h1::a_request_hidden_in_a_body_is_never_served` |
| §6.1 "A recipient MUST be able to parse the chunked transfer coding" | MUST | covered | `conformance_h1::a_chunked_body_with_extensions_and_trailers_is_read_to_its_end`, `codec::chunked_round_trip` |
| §6.1 "A sender MUST NOT apply the chunked transfer coding more than once to a message body" | MUST | covered | Framing is written once, from the body, never copied from a head: `codec::response_heads_on_the_wire`, `codec::upstream_request_heads_on_the_wire`. Received `chunked` twice is a 400: *malformed: chunked twice* |
| §6.1 "If any transfer coding other than chunked is applied to a request's content, the sender MUST apply chunked as the final transfer coding" (upstream) | MUST | covered | Only `chunked` is ever forwarded: `codec::transfer_encoding_framing` |
| §6.1 "If any transfer coding other than chunked is applied to a response's content, the sender MUST either apply chunked as the final transfer coding or terminate the message by closing the connection." | MUST | covered | Responses are length-delimited, chunked, or close-delimited to HTTP/1.0 clients: `codec::http10_clients_get_no_chunked_framing`, `e2e_proxy::a_close_delimited_origin_does_not_cost_the_client_its_connection` |
| §6.1 "Any recipient along the request/response chain MAY decode the received transfer coding(s)" | MAY | covered | Decoded for HTTP/1.0 clients: `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §6.1 "Transfer-Encoding MAY be sent in a response to a HEAD request or in a 304" | MAY | covered | A HEAD response carries the framing GET would have: `e2e_proxy::a_head_request_gets_the_head_only`. A 304 carries none: `conformance_h1::responses_without_content_carry_no_framing` |
| §6.1 "A server MUST NOT send a Transfer-Encoding header field in any response with a status code of 1xx (Informational) or 204 (No Content)." | MUST | covered | `codec::statuses_without_content_get_no_framing`, `conformance_h1::responses_without_content_carry_no_framing` |
| §6.1 "A server MUST NOT send a Transfer-Encoding header field in any 2xx (Successful) response to a CONNECT request" | MUST | fixed | An origin-form `CONNECT /x` was routed and could be answered 2xx with framing. [#27](https://github.com/GustavoWidman/upstreamer/pull/27), `codec::targets_that_are_not_clean_paths` |
| §6.1 "A server that receives a request message with a transfer coding it does not understand SHOULD respond with 501 (Not Implemented)." | SHOULD | fixed | `gzip, chunked` got 400. [#28](https://github.com/GustavoWidman/upstreamer/pull/28), `codec::transfer_encoding_framing` |
| §6.1 "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1" | MUST | covered | `codec::http10_clients_get_no_chunked_framing`, `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §6.1 "A server MAY reject a request that contains both Content-Length and Transfer-Encoding …"; "Regardless, the server MUST close the connection after responding to such a request" | MAY, MUST | covered | Rejected with 400 and closed: *malformed: Content-Length and Transfer-Encoding*, *Transfer-Encoding and Content-Length*; `e2e_proxy::a_request_for_no_site_or_with_a_bad_head_is_refused` |
| §6.1 "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty … and close the connection" | MUST | covered | *malformed: Transfer-Encoding in HTTP/1.0*; responses: `codec::response_smuggling_corpus_is_refused` |
| §6.2 "A sender MUST NOT send a Content-Length header field in any message that contains a Transfer-Encoding header field." | MUST | covered | `codec::response_heads_on_the_wire` (a head with both gets one framing field), `codec::upstream_requests_round_trip`, `codec::responses_round_trip` |
| §6.3 rules 1 and 2: a client "MUST ignore any Content-Length or Transfer-Encoding header fields" in responses to HEAD, 1xx, 204, 304 and 2xx to CONNECT (upstream) | MUST | covered | `codec::response_framing`; no CONNECT goes upstream ([#27](https://github.com/GustavoWidman/upstreamer/pull/27)) |
| §6.3 rule 3: both fields present; "An intermediary that chooses to forward the message MUST first remove the received Content-Length field" | MUST | covered | Never forwarded: refused with 400 (requests) or 502 (responses). *malformed: Content-Length and Transfer-Encoding*; `codec::response_smuggling_corpus_is_refused` |
| §6.3 rule 4: "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding … the server MUST respond with the 400 (Bad Request) status code and then close the connection." | MUST | covered | *malformed: chunked not last*, *a coding without chunked*, *chunked with a parameter*; `codec::smuggling_corpus_is_refused` |
| §6.3 rule 5: an invalid Content-Length "MUST treat it as an unrecoverable error, unless … all values in the list are the same"; "the server MUST respond with a 400 (Bad Request) status code and then close the connection." | MUST | covered | *malformed: Content-Length not a number*, *signed Content-Length*, *Content-Length past 64 bits*, *differing Content-Length list*, *differing Content-Length lines*; identical values accepted: `codec::content_length_framing` |
| §6.3 rule 5, response to a proxy: "the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway)" | MUST | covered | `codec::response_smuggling_corpus_is_refused` (the proxy answers any refused head with 502) |
| §6.3 a Content-Length body cut short: "the recipient MUST consider the message to be incomplete and close the connection." | MUST | covered | `server::a_client_that_closes_mid_body_fails_the_body`, `e2e_proxy::a_client_that_leaves_mid_upload_closes_the_upstream_connection` |
| §6.3 rule 6: a request without Content-Length or Transfer-Encoding has no body | grammar | covered | `conformance_h1::a_request_hidden_in_a_body_is_never_served`, `codec::request_line_fields_and_head_length` |
| §6.3 "a server SHOULD generate encoding or length-delimited messages whenever possible." | SHOULD | covered | A close-delimited origin body is re-chunked for HTTP/1.1 clients: `e2e_proxy::a_close_delimited_origin_does_not_cost_the_client_its_connection` |
| §6.3 "A server MAY reject a request that contains a message body but not a Content-Length by responding with 411" | MAY | covered | Not rejected: chunked request bodies are relayed. `e2e_proxy::a_chunked_request_passes_through_byte_identical` |
| §6.3 "A user agent that sends a request that contains a message body MUST send either a valid Content-Length header field or use the chunked transfer coding." (upstream) | MUST | covered | `codec::upstream_requests_round_trip` |

### §7 Transfer codings

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §7.1 "A recipient MUST be able to parse and decode the chunked transfer coding." | MUST | covered | `codec::chunked_bodies_end_where_the_last_chunk_ends`, `codec::chunked_round_trip`, `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §7.1 "recipients MUST anticipate potentially large hexadecimal numerals and prevent parsing errors due to integer conversion overflows" | MUST | covered | Sizes up to 16 hex digits (`ffffffffffffffff`) parse, 17 are refused: `codec::chunked_trailers_and_extensions`, `codec::chunked_smuggling_corpus_is_refused`; over a socket the refusal is a 400 with [#31](https://github.com/GustavoWidman/upstreamer/pull/31) |
| §7.1 chunk-size is `1*HEXDIG`: leading zeros | grammar | covered, deviation past 16 digits | `005` and `0000` are read: `conformance_h1::a_chunked_body_with_extensions_and_trailers_is_read_to_its_end`. A size written with more than 16 digits is refused even when leading zeros keep its value small: the bound keeps the scan from counting digits without end |
| §7.1 "The chunked coding does not define any parameters. Their presence SHOULD be treated as an error." | SHOULD | covered | *malformed: chunked with a parameter* |
| §7.1.1 "A recipient MUST ignore unrecognized chunk extensions." | MUST | covered | `conformance_h1::a_chunked_body_with_extensions_and_trailers_is_read_to_its_end`, `codec::chunked_trailers_and_extensions` |
| §7.1.1 a server "ought to limit the total length of chunk extensions … and generate an appropriate 4xx (Client Error) response if that amount is exceeded" | (no keyword) | fixed | Limit 4 KiB per chunk line; past it the connection closed without a response, now 400: [#31](https://github.com/GustavoWidman/upstreamer/pull/31), `e2e_proxy::a_request_body_with_broken_chunk_framing_gets_400` |
| §7.1.2 "A recipient that removes the chunked coding from a message MAY selectively retain or discard the received trailer fields." | MAY | covered | Discarded when decoding (`codec::chunked_trailers_and_extensions`), forwarded unchanged when the chunked body passes through (`conformance_h1::a_chunked_body_with_extensions_and_trailers_is_read_to_its_end`), and discarded from every request in a config with a `forwardAuth` step, since an origin may merge a field that names the user: `e2e_forward_auth::trailers_do_not_bring_an_identity_field_back`. Trailer sections are limited to 32 KiB |
| §7.1.2 "A recipient that retains a received trailer field MUST either store/forward the trailer field separately from the received header fields or merge" | MUST | covered | Forwarded in the trailer section, byte for byte: `conformance_h1::a_chunked_body_with_extensions_and_trailers_is_read_to_its_end` |
| §7.1.2 "A recipient MUST NOT merge a received trailer field into the header section unless its corresponding header field definition explicitly permits" (also RFC 9110 §6.5.1) | MUST | covered | Never merged: `codec::chunked_trailers_and_extensions` (decoding yields data only) |
| §7.2 "The presence of parameters with any of these compression codings SHOULD be treated as an error." | SHOULD | n/a | No compression transfer coding is implemented; any coding before `chunked` is refused with 501 ([#28](https://github.com/GustavoWidman/upstreamer/pull/28)) |
| §7.3 registry rules | MUST, SHOULD | n/a | Registration requirements |
| §7.4 TE: "A client MUST NOT send the chunked transfer coding name in TE"; "a sender of TE MUST also send a "TE" connection option" (upstream) | MUST | covered | TE is hop-by-hop and never sent upstream: `codec::upstream_request_heads_on_the_wire` |

### §8 Incomplete messages

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §8 "A server that receives an incomplete request message … MAY send an error response prior to closing the connection." | MAY | covered | A head that does not finish within the header timeout gets 408: `e2e_proxy::a_slow_request_head_is_cut_at_the_header_timeout`. A client that leaves mid-body gets no response: `e2e_proxy::a_client_that_leaves_mid_upload_closes_the_upstream_connection` |
| §8 "A client that receives an incomplete response message … MUST record the message as incomplete." | MUST | n/a | A requirement on clients: how a cut origin response reaches the client is proxy semantics |

### §9 Connection management

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §9.3 "HTTP implementations SHOULD support persistent connections." | SHOULD | covered | `e2e_proxy::a_thousand_requests_reuse_one_upstream_connection` (one client connection), `conformance_h1::a_request_hidden_in_a_body_is_never_served` (four requests on one connection) |
| §9.3 "A server that does not support persistent connections MUST send the "close" connection option in every response" | MUST | n/a | Persistent connections are supported. Every response after which the server closes carries `connection: close`: `e2e_proxy::a_request_for_no_site_or_with_a_bad_head_is_refused` |
| §9.3 HTTP/1.1 persists unless "close"; HTTP/1.0 persists only with "keep-alive" | grammar | covered | `codec::keep_alive_by_version`, `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §9.3 "A server MUST read the entire request message body or close the connection after sending its response" | MUST | covered | A short unread body is drained, a long one or one held back for `100 Continue` closes: `e2e_proxy::an_unread_request_body_is_skipped_to_keep_the_connection`, `e2e_proxy::expect_100_continue_is_answered_before_the_body_is_read`, `server::an_unread_body_is_classified_by_what_is_still_to_come` |
| §9.3 "A proxy server MUST NOT maintain a persistent connection with an HTTP/1.0 client" | MUST | n/a | upstreamer is a gateway, the origin server of its clients (RFC 9110 §3.7); the rule is for proxies that pass an HTTP/1.0 `Keep-Alive` on blindly (Appendix C.2.2). It keeps an HTTP/1.0 connection only on `Connection: keep-alive` and answers it with `connection: keep-alive`: `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §9.3.2 "A server MAY process a sequence of pipelined requests in parallel …, but it MUST send the corresponding responses in the same order that the requests were received." | MUST | covered | Processed one at a time, in order: `e2e_proxy::pipelined_requests_are_answered_in_order`, `conformance_h1::a_request_hidden_in_a_body_is_never_served` |
| §9.3.2 "An intermediary that receives pipelined requests MAY pipeline those requests when forwarding them inbound" | MAY | n/a | Not done: one request at a time per upstream connection |
| §9.3.2 a pipelining intermediary "SHOULD forward any received responses and then close the corresponding outbound connection(s)" | SHOULD | n/a | It does not pipeline inbound |
| §9.5 "A client or server that wishes to time out SHOULD issue a graceful close on the connection." | SHOULD | covered | Idle connections end with a FIN (and a TLS closure alert): `e2e_proxy::an_idle_connection_is_closed_at_the_keep_alive_timeout`, `conformance_h1::a_tls_connection_ends_with_a_closure_alert` |
| §9.5 "A client, server, or proxy MAY close the transport connection at any time"; servers "will usually have some timeout value beyond which they will no longer maintain an inactive connection": a client that takes nothing of a response | defense | fixed | [#108](https://github.com/GustavoWidman/upstreamer/pull/108): a write to a client that stopped reading waited without a bound, holding the task, its buffers, the open file and a proxied response's origin connection (the slow read, CWE-400; HTTP/2's is CVE-2019-9517 in [http2.md](http2.md)). The connection is closed once the client has taken nothing for `timeouts.keepAlive`. `conformance_h1::a_client_that_takes_nothing_of_a_response_is_closed_after_the_keep_alive_timeout` (proxied and from a file, cleartext and TLS), `net::tests::a_write_gives_up_on_a_peer_that_takes_nothing_for_the_stall_limit` |
| §9.5 "Implementations SHOULD constantly monitor open connections for a received closure signal and respond to it as appropriate" | SHOULD | covered | `e2e_proxy::a_client_that_leaves_while_the_origin_is_silent_closes_the_upstream_connection` |
| §9.5 "A server SHOULD sustain persistent connections, when possible" | SHOULD | covered | No per-connection request cap: `e2e_proxy::a_thousand_requests_reuse_one_upstream_connection` |
| §9.5 a client "SHOULD monitor the network connection for an error response while it is transmitting the request" (upstream) | SHOULD | covered | `e2e_proxy::an_origin_that_answers_before_the_upload_ends_is_heard` |
| §9.6 "A sender SHOULD send a Connection header field … containing the "close" connection option when it intends to close a connection." | SHOULD | covered | The whole *malformed* table, `e2e_proxy::a_request_for_no_site_or_with_a_bad_head_is_refused`, `server::a_request_that_arrived_is_answered_while_idle_connections_close` |
| §9.6 "A server that receives a "close" connection option MUST initiate closure of the connection … after it sends the final response"; "The server SHOULD send a "close" connection option in its final response"; "The server MUST NOT process any further requests received on that connection." | MUST, SHOULD | covered | `conformance_h1::a_request_that_asks_to_close_is_the_last_served` (a pipelined request behind it is not served) |
| §9.6 "A server that sends a "close" connection option MUST initiate closure of the connection … The server MUST NOT process any further requests" | MUST | covered | `e2e_proxy::a_request_for_no_site_or_with_a_bad_head_is_refused`, `e2e_proxy::expect_100_continue_is_answered_before_the_body_is_read` |
| §9.6 closing in stages (half-close, then read until the client closes) | (no keyword) | covered | When request bytes may still arrive (a refused head, an unread body) the server half-closes and reads for up to two seconds: `e2e_proxy::an_origin_that_answers_before_the_upload_ends_is_heard` |
| §9.7 "All HTTP data MUST be sent as TLS "application data"" | MUST | covered | `conformance_h1::a_tls_connection_ends_with_a_closure_alert` |
| §9.8 "Servers MUST attempt to initiate an exchange of closure alerts with the client before closing the connection." | MUST | covered | `conformance_h1::a_tls_connection_ends_with_a_closure_alert` (fails when the alert is not sent) |
| §9.8 "Servers SHOULD be prepared to receive an incomplete close from the client" | SHOULD | covered | `conformance_h1::a_tls_connection_ends_with_a_closure_alert` (a client closes without its alert, and the next one is served) |
| §9.2, §9.3, §9.3.2, §9.6, §9.8 client-only requirements (matching responses to requests, retrying, not pipelining after errors, closing after "close", sending closure alerts) | MUST, SHOULD | n/a | Requirements on clients; upstreamer's upstream connections send one request at a time |
| §10.1 "A recipient of "message/http" data MUST replace any obsolete line folding" | MUST | n/a | upstreamer does not consume `message/http` |

## RFC 9110: framing of the message

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §6.2 "A server SHOULD send a response version equal to the highest version to which the server is conformant that has a major version less than or equal to the one received"; "A server MUST NOT send a version to which it is not conformant." | SHOULD, MUST | covered | `HTTP/1.1` to HTTP/1.0 and HTTP/1.1 clients: `e2e_proxy::an_http_1_0_client_gets_a_body_it_can_read` |
| §6.2 "A recipient that receives a message with a major version number that it implements and a minor version number higher than what it implements SHOULD process the message as if it were in the highest minor version" | SHOULD | fixed | `HTTP/1.2` got 505. [#29](https://github.com/GustavoWidman/upstreamer/pull/29), `codec::versions` |
| §6.5.1 "A sender MUST NOT generate a trailer field unless the sender knows the corresponding header field name's definition permits" | MUST | n/a | The server generates no trailer field; chunked bodies it writes end with an empty trailer section. Trailers it forwards are the sender's (`conformance_h1::a_chunked_body_with_extensions_and_trailers_is_read_to_its_end`) |
| §6.6.1 "An origin server with a clock … MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses" | MUST | covered | Every answer upstreamer makes itself gets `date`: `e2e_sites::heimdall_serves_its_app_shell_assets_and_api` (a file), the *malformed* table (a 400). Proxied responses: see "Outside this ledger" |
| §8.6 "a server MUST NOT send Content-Length in such a response [to HEAD] unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method." | MUST | covered | `e2e_proxy::a_head_request_gets_the_head_only` (a local answer's length, an origin's own) |
| §8.6 the same for a 304: "a server MUST NOT send Content-Length in such a response unless its field value equals" the 200's | MUST | covered | A 304 never carries one, an origin's is dropped: `conformance_h1::responses_without_content_carry_no_framing` |
| §8.6 "A server MUST NOT send a Content-Length header field in any response with a status code of 1xx (Informational) or 204 (No Content)." | MUST | covered | `codec::statuses_without_content_get_no_framing`, `conformance_h1::responses_without_content_carry_no_framing` (an origin's 204 with `content-length: 0`, a local 204 with a configured body) |
| §8.6 "A server MUST NOT send a Content-Length header field in any 2xx (Successful) response to a CONNECT request" | MUST | fixed | [#27](https://github.com/GustavoWidman/upstreamer/pull/27) |
| §8.6 "in the absence of Transfer-Encoding, an origin server SHOULD send a Content-Length header field when the content size is known prior to sending the complete header section." | SHOULD | covered | `codec::response_heads_on_the_wire`, `e2e_proxy::a_head_request_gets_the_head_only` |
| §8.6 "a recipient MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows" | MUST | covered | Up to 2^64−1 is read (`codec::content_length_framing`), 2^64 is a 400 (*malformed: Content-Length past 64 bits*) |
| §8.6 "a sender MUST NOT forward a message with a Content-Length header field value that is known to be incorrect" or "that does not match the ABNF" | MUST | covered | Content-Length is never copied from a head; the writer computes it from the body: `codec::response_heads_on_the_wire`, `codec::upstream_request_heads_on_the_wire` |
| §8.6 "a recipient of a Content-Length header field value consisting of the same decimal value repeated as a comma-separated list … MAY either reject the message as invalid or replace that invalid field value with a single instance" | MAY | covered | Replaced: `codec::content_length_framing` (`42, 42`) |
| §9.1 "All general-purpose servers MUST support the methods GET and HEAD." | MUST | covered | `e2e_proxy::a_head_request_gets_the_head_only` |
| §9.1 "An origin server that receives a request method that is unrecognized or not implemented SHOULD respond with the 501 (Not Implemented) status code." | SHOULD | fixed (CONNECT) | Other methods go to the route: proxied, or answered by the file server with 405 and `allow`. CONNECT: [#27](https://github.com/GustavoWidman/upstreamer/pull/27) |
| §9.3.2 "The HEAD method is identical to GET except that the server MUST NOT send content in the response." | MUST | covered | `e2e_proxy::a_head_request_gets_the_head_only` (the next response on the connection reads clean) |
| §9.3.2 "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET." | SHOULD | covered | Local answers and files are built as for GET, with the same encoding negotiation: `e2e_proxy::a_head_request_gets_the_head_only`. Proxied HEADs carry the origin's fields |
| §9.3.6 "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT." | MUST | fixed | [#27](https://github.com/GustavoWidman/upstreamer/pull/27), `codec::targets_that_are_not_clean_paths` |
| §9.3.6 "A server MUST reject a CONNECT request that targets an empty or invalid port number" | MUST | fixed | Every CONNECT is refused, with 501: [#27](https://github.com/GustavoWidman/upstreamer/pull/27) |
| §10.1.1 "A server that receives an Expect field value containing a member other than 100-continue MAY respond with a 417 (Expectation Failed)" | MAY | fixed | Expect is never forwarded, so such an expectation could not be met, and the request was served as if it had none. [#32](https://github.com/GustavoWidman/upstreamer/pull/32), `codec::expect_continue` |
| §10.1.1 "A server that receives a 100-continue expectation in an HTTP/1.0 request MUST ignore that expectation." | MUST | covered | `conformance_h1::an_http_1_0_client_gets_no_interim_response`, `codec::expect_continue` |
| §10.1.1 "A server MAY omit sending a 100 (Continue) response if it has already received some or all of the content … or if the framing indicates that there is no content." | MAY | covered | `100 Continue` is written only when a route reads a body that has not arrived: `server::continue_is_sent_once_when_the_body_is_first_read_for` |
| §10.1.1 an origin server "MUST send either: an immediate response with a final status code … or an immediate 100 (Continue) response"; "MUST NOT wait for the content before sending the 100 (Continue) response." | MUST | covered | `e2e_proxy::expect_100_continue_is_answered_before_the_body_is_read` (100 before the body; a route that does not read it answers at once) |
| §10.1.1 "A server that sends a 100 (Continue) response MUST ultimately send a final status code" | MUST | covered | Same test |
| §10.1.1 "A server that responds with a final status code before reading the entire request content SHOULD indicate whether it intends to close the connection … or continue reading" | SHOULD | covered | `connection: close` when it will not read on: `e2e_proxy::expect_100_continue_is_answered_before_the_body_is_read`, `e2e_proxy::an_origin_that_answers_before_the_upload_ends_is_heard` |
| §10.1.1 a proxy "MUST either: send an immediate response with a final status code … or forward the request toward the origin server" | MUST | n/a | Expect is answered here, as an origin server would, and never forwarded |
| §15.2 "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client." | MUST | covered | `conformance_h1::an_http_1_0_client_gets_no_interim_response`. An origin's interim responses other than 101 are not relayed to an HTTP/1.x client: `conformance_proxy::an_http11_client_gets_no_103` |
| §15.2 "A proxy MUST forward 1xx responses unless the proxy itself requested the generation of the 1xx response." | MUST | n/a | upstreamer is a gateway; it consumes an origin's interim responses. A 103 goes on only to HTTP/2 and HTTP/3 clients, from a step with `earlyHints` ([proxy.md](proxy.md)) |
| §15.2.2 101: "The server MUST generate an Upgrade header field in the response" | MUST | covered | `codec::switching_protocols_keeps_upgrade`, `e2e_proxy::a_websocket_echoes_through_the_proxy` |
| §15.3.5 a 204 "is terminated by the end of the header section; it cannot contain content or trailers." | (definition) | covered | `conformance_h1::responses_without_content_carry_no_framing` |
| §15.4.5 a 304 "is terminated by the end of the header section; it cannot contain content or trailers." | (definition) | covered | `conformance_h1::responses_without_content_carry_no_framing` |
| §15.4.5 "The server generating a 304 response MUST generate any of the following header fields that would have been sent in a 200 (OK) response to the same request: Content-Location, Date, ETag, and Vary; Cache-Control and Expires" | MUST | covered | The file server's 304 carries the ETag and Vary of the 200: `files::tests::heimdall_root_revalidates_to_304_by_the_sidecar_etag`. Date is added to every answer upstreamer makes (row §6.6.1); site header edits such as Cache-Control apply to a 304 as to a 200 |
| §15.5.14 413 Content Too Large | MAY | covered | Answered by a proxy step for a body over its `maxBody`; without the setting there is no limit. The connection closes unless the rest of the body is short enough to skip: `e2e_max_body::an_http1_body_passes_up_to_its_limit_and_not_a_byte_further`, `e2e_max_body::a_chunked_body_that_grows_past_its_limit_closes_both_connections` |
| RFC 6585 431 Request Header Fields Too Large | — | covered | `e2e_proxy::an_oversized_head_gets_431` |

## Request smuggling, as a whole

A request whose length two parsers could read differently is refused before any byte of it goes
upstream, with 400 and the close; `src/proto/h1/codec.rs` lists the rules. The evidence:

- every ambiguous head in the *malformed* table and in `codec::smuggling_corpus_is_refused`:
  both framing fields, repeated or listed Content-Length that differ, Content-Length that is
  not `1*DIGIT`, Transfer-Encoding without a single final `chunked`, Transfer-Encoding in
  HTTP/1.0, underscore aliases of the framing field names, obs-fold, bare CR or LF, whitespace
  before a colon, NUL and control bytes;
- chunk framing that could be split differently (`codec::chunked_smuggling_corpus_is_refused`),
  answered 400 once the head was accepted ([#31](https://github.com/GustavoWidman/upstreamer/pull/31));
- `conformance_h1::a_request_hidden_in_a_body_is_never_served`: a request inside a
  Content-Length body, a chunked body and a body a route skips is never served;
- requests forwarded upstream are re-serialised, never copied, with framing written from the
  body: `codec::upstream_requests_round_trip` and the `request` fuzz target (the forwarded head
  parses back to the same request and framing);
- the `chunked` fuzz target (a scan split anywhere agrees with the whole and with decoding) and
  the `h1_conn` fuzz target (`codec::harness::check_conversation`: at most one response per
  request, in order, each whole by its framing, nothing after a response that closes).

## Outside this ledger

Seen while auditing, owned by proxy semantics rather than HTTP/1.1 framing:

- RFC 9110 §6.6.1: "A recipient with a clock that receives a response message without a Date
  header field MUST record the time it was received and append a corresponding Date header
  field … if it is … forwarded downstream." A proxied response without Date is forwarded
  without one; `date` is added only to answers upstreamer makes itself.
- RFC 9110 §9.3.2 for proxied responses that upstreamer compresses on the fly: whether a HEAD
  gets the encoding fields a GET would is not covered by a test here.
