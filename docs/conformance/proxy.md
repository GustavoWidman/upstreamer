# Proxy conformance

What RFC 9110, RFC 9112, RFC 9113, RFC 9114, RFC 6455 and RFC 7239 require of upstreamer as a
reverse proxy, RFC 7617 of its `basicAuth` step, and where each requirement is held.

In RFC 9110's terms upstreamer is a gateway (§3.7): "an intermediary that acts as an origin
server for the outbound connection but translates received requests and forwards them inbound
to another server or servers". That decides which rules apply:

- every requirement on an *intermediary* applies;
- toward the client, the requirements on an *origin server* apply;
- toward the origin, the requirements on a *client* or *user agent* apply;
- a requirement on a *proxy* (an intermediary the client chose) does not bind a gateway. Those
  are listed where they touch what upstreamer does, with what it does instead.

Origins are HTTP/1.1, so every request upstreamer forwards is an HTTP/1.1 request, whatever
protocol the client spoke.

Status:

- **covered**: upstreamer does what the requirement asks, and the named test fails if it stops.
- **fixed**: upstreamer did not, and the named pull request makes it, with a test that fails
  without the change.
- **deviation**: upstreamer does something else, for the reason given.
- **not applicable**: the requirement is for a role or a feature upstreamer does not have.

Tests are named `file::test`, under `tests/`, except `lib::module::test`, a unit test of the
crate. Every `conformance_proxy` test drives the binary through a client socket and an origin
socket.

## Connection-specific fields

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §7.6: an intermediary "MUST implement the Connection header field ... and exclude fields from being forwarded that are only intended for the incoming connection" | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_the_origin`, `conformance_proxy::fields_for_one_hop_do_not_reach_the_client` |
| RFC 9110 §7.6.1: for each connection option, "remove any header or trailer field(s) from the message with the same name ... and then remove the Connection header field itself", in requests | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_the_origin`, `e2e_proxy::the_origin_gets_the_clients_request_with_forwarding_fields` |
| The same, in responses, to HTTP/1.1, HTTP/2 and HTTP/3 clients | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_the_client`, `conformance_proxy::fields_for_one_hop_do_not_reach_http2_and_http3_clients` |
| The same, for a Host that Connection names | MUST | deviation | Host is kept. Every HTTP/1.1 request needs exactly one (RFC 9112 §3.2), and the sender broke §7.6.1 ("A sender MUST NOT send a connection option corresponding to a field that is intended for all recipients"). `conformance_proxy::fields_for_one_hop_do_not_reach_the_origin` |
| The same, for a trailer field that Connection names | MUST | deviation | A chunked body crosses between HTTP/1.1 peers byte for byte, trailers included, so a trailer named by Connection is relayed. Removing it means re-encoding the end of every chunked body for a connection option no client sends; the chunk scanner is the HTTP/1.1 codec's. |
| RFC 9110 §7.6.1: "intermediaries SHOULD remove or replace fields that are known to require removal before forwarding": Proxy-Connection, Keep-Alive, TE, Transfer-Encoding, Upgrade | SHOULD | covered | Both directions: `conformance_proxy::fields_for_one_hop_do_not_reach_the_origin`, `conformance_proxy::fields_for_one_hop_do_not_reach_the_client`. Transfer-Encoding is replaced by the framing upstreamer writes. |
| RFC 9110 §6.6.2: a sender of trailer fields "SHOULD generate a Trailer header field"; Trailer is not a field for one hop | SHOULD | fixed | [#43](https://github.com/GustavoWidman/upstreamer/pull/43), `e2e_proxy::the_trailer_field_passes_with_the_trailers_it_announces` |
| RFC 9110 §11.7.1, §11.7.2: Proxy-Authenticate and Proxy-Authorization are for the proxy that asked; "A proxy MAY relay the credentials" | MAY | not applicable | upstreamer never asks for proxy credentials, so both pass as end-to-end fields. |
| RFC 9113 §8.2.2: an HTTP/2 request with connection-specific fields "MUST be treated as malformed"; `te` only as `trailers`. RFC 9113 §10.3: "MUST validate fields ... before translating" | MUST | covered | `h2spec::h2spec_passes_on_a_local_route_and_a_proxied_route` runs h2spec's §8.1.2 cases against a proxied route, required in CI; `lib::proto::h2::tests::malformed_requests_are_reset_and_the_connection_goes_on` |
| RFC 9114 §4.2: an HTTP/3 request with connection-specific fields "MUST be treated as malformed"; §4.1.2: an intermediary "MUST NOT forward a malformed request" | MUST | fixed | [#35](https://github.com/GustavoWidman/upstreamer/pull/35): the stream is reset with H3_MESSAGE_ERROR and nothing reaches the origin, nor a field `connection` names. `e2e_h3::malformed_requests_are_reset_with_h3_message_error` |
| RFC 9113 §8.2.2, RFC 9114 §4.2: an intermediary translating to HTTP/2 or HTTP/3 "MUST remove connection-specific header fields" | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_http2_and_http3_clients`; in a 103 passed on, `conformance_proxy::a_103_passed_on_loses_the_fields_for_one_hop` |

## Fields that pass

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §5.1: "A proxy MUST forward unrecognized header fields unless the field name is listed in the Connection header field" | MUST | covered | `conformance_proxy::end_to_end_request_fields_pass_in_order`, `conformance_proxy::fields_for_one_hop_do_not_reach_the_client` |
| RFC 9110 §5.3: "a proxy MUST NOT change the order of these field line values when forwarding a message" | MUST | covered | Requests: `conformance_proxy::end_to_end_request_fields_pass_in_order`. Responses (Set-Cookie): `conformance_proxy::fields_for_one_hop_do_not_reach_the_client`, `conformance_proxy::fields_for_one_hop_do_not_reach_http2_and_http3_clients` |
| RFC 9110 §11.6.2: "A proxy forwarding a request MUST NOT modify any Authorization header fields" | MUST | covered | `conformance_proxy::end_to_end_request_fields_pass_in_order`. A `basicAuth` step consumes the field, as the origin server that it is to the client ([Basic authentication](#basic-authentication)), and a `forwardAuth` step that copies it replaces it. |
| RFC 9110 §11.6.1: "A proxy forwarding a response MUST NOT modify any WWW-Authenticate header fields" | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_the_client` |
| RFC 9110 §10.2.1: "A proxy MUST NOT modify the Allow header field" | MUST | covered | `conformance_proxy::fields_for_one_hop_do_not_reach_the_client`. Only the file server's own 405 gets an Allow from upstreamer. |
| RFC 9110 §7.7: "A proxy MUST NOT transform the content ... of a response message that contains a no-transform cache directive" | MUST | covered | `conformance_proxy::a_response_marked_no_transform_is_not_compressed` |
| RFC 9110 §12.5.5: "A proxy MUST NOT generate "*" in a Vary field value" | MUST | covered | upstreamer only merges `Accept-Encoding` into Vary: `e2e_sites::a_large_page_is_compressed_on_the_fly_and_a_large_file_is_sent_whole` |
| RFC 9110 §7.7: "A proxy SHOULD NOT modify header fields that provide information about the endpoints of the communication chain" | SHOULD | deviation | A gateway speaks for the origin, so its operator may edit fields (`headers` on a site or a proxy step). X-Forwarded-For, X-Real-IP and the other client address fields are rewritten by default, below. |

## Via

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §7.6.3: "An HTTP-to-HTTP gateway MUST send an appropriate Via header field in each inbound request message" | MUST | covered | `conformance_proxy::via_names_the_protocol_the_client_spoke`: `1.1`, `1.0`, `2` and `3`, after the client's Via |
| The same, once per hop when an error route proxies a request whose origin failed | MUST | fixed | [#21](https://github.com/GustavoWidman/upstreamer/pull/21), `e2e_proxy::an_error_route_forwards_the_clients_request_with_one_via` |
| RFC 9110 §7.6.3: the protocol name is omitted "if and only if it would be "HTTP""; the received-by is a host or a pseudonym | MUST | covered | `conformance_proxy::via_names_the_protocol_the_client_spoke` (`1.1 upstreamer`) |
| RFC 9110 §7.6.3: an intermediary at a firewall "SHOULD NOT forward the names and ports of hosts within the firewall region" | SHOULD | covered | The received-by is the pseudonym `upstreamer`, never a host or port: `conformance_proxy::via_names_the_protocol_the_client_spoke` |
| RFC 9110 §7.6.3: a gateway "MAY send a Via header field in forwarded response messages" | MAY | covered | None is sent: `conformance_proxy::via_names_the_protocol_the_client_spoke` |
| RFC 9110 §7.6: "An intermediary MUST NOT forward a message to itself unless it is protected from an infinite request loop" | MUST | covered | Each pass adds a Via field line, so a request that comes back crosses the field limit (`limits.maxHeaderFields`, 100 by default) after about 95 passes and is refused with 431, which travels back out: `conformance_proxy::a_proxy_that_forwards_to_itself_ends_the_loop` |

## Max-Forwards, TRACE and OPTIONS

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §7.6.2: an intermediary receiving TRACE or OPTIONS with Max-Forwards "MUST check and update its value prior to forwarding the request" | MUST | fixed | [#24](https://github.com/GustavoWidman/upstreamer/pull/24), `e2e_proxy::max_forwards_counts_down_on_trace_and_options_and_stops_at_zero` |
| RFC 9110 §7.6.2: at 0 "the intermediary MUST NOT forward the request; instead, the intermediary MUST respond as the final recipient" | MUST | fixed | [#24](https://github.com/GustavoWidman/upstreamer/pull/24): OPTIONS gets 200 with `Content-Length: 0` (§9.3.7), TRACE gets 501 |
| RFC 9110 §7.6.2: above 0, "the lesser of a) the received value decremented by one (1) or b) the recipient's maximum supported value" | MUST | fixed | [#24](https://github.com/GustavoWidman/upstreamer/pull/24); the maximum is 2^64 − 1 |
| RFC 9110 §7.6.2: "A recipient MAY ignore a Max-Forwards header field received with any other request methods" | MAY | fixed | [#24](https://github.com/GustavoWidman/upstreamer/pull/24): ignored, and forwarded as received |
| RFC 9110 §9.3.7: "A proxy MUST NOT generate a Max-Forwards header field while forwarding a request unless that request was received with a Max-Forwards field" | MUST | fixed | [#24](https://github.com/GustavoWidman/upstreamer/pull/24), same test |
| RFC 9110 §9.3.8: the final recipient of TRACE "SHOULD reflect the message received ... as the content of a 200 (OK) response" | SHOULD | deviation | A TRACE at Max-Forwards 0 gets 501. Reflecting request fields back is the cross-site tracing vector, and upstreamer implements no TRACE of its own. Any other TRACE goes to the origin, which decides. |
| RFC 9110 §9.3.8: "A client MUST NOT send content in a TRACE request" | MUST | deviation | A TRACE is forwarded as the client sent it. The rule is on the client that generates it; upstreamer adds no content. |

## Host and the request target

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9112 §3.2: a client "MUST send a Host header field in all HTTP/1.1 request messages", empty when the target has no authority | MUST | covered | `conformance_proxy::an_http10_request_without_a_host_reaches_the_origin_with_one` |
| RFC 9112 §3.2.2: a proxy receiving absolute-form "MUST ignore the received Host header field ... and instead replace it with the host information of the request-target"; "A server MUST accept the absolute-form" | MUST | covered | `conformance_proxy::an_absolute_form_target_replaces_the_host` |
| RFC 9110 §7.7: "A proxy MUST NOT change the host name if the target URI contains a fully qualified domain name" and "MUST NOT modify the "absolute-path" and "query" parts" | MUST | covered | The client's Host and target pass byte for byte: `e2e_proxy::the_origin_gets_the_clients_request_with_forwarding_fields`. A route that rewrites the path (`stripPrefix`, `rewrite`) is the operator's, as a gateway's: `e2e_proxy::a_stripped_prefix_is_cut_from_the_forwarded_target` |
| RFC 9112 §3.2.4: the asterisk-form is for a server-wide OPTIONS only; "the last proxy on the request chain MUST send a request-target of "*"" for an absolute-form OPTIONS with an empty path | MUST | fixed | HTTP/1.1, and `*` forwarded as `*`: [#30](https://github.com/GustavoWidman/upstreamer/pull/30). HTTP/2 and HTTP/3: [#34](https://github.com/GustavoWidman/upstreamer/pull/34), `lib::msg::tests::the_asterisk_is_a_target_for_options_only` |
| RFC 9113 §8.3.1: `:path` is `*` only "for an OPTIONS request" | MUST | fixed | [#34](https://github.com/GustavoWidman/upstreamer/pull/34), `lib::proto::h2::tests::requests_that_cannot_be_routed_start_with_their_status` |
| RFC 9113 §8.3.1: an intermediary generating a Host "MUST use the value from the ":authority" pseudo-header field" | MUST | covered | `conformance_proxy::http2_and_http3_requests_reach_an_http11_origin_with_host_and_one_cookie`. A Host that differs only in letter case is kept: hosts compare without case. |
| RFC 9113 §8.3.1: "A server SHOULD treat a request as malformed if it contains a Host header field that identifies an entity that differs from the entity in the ":authority"" | SHOULD | covered | HTTP/2: `conformance_proxy::an_http2_request_whose_host_disagrees_with_its_authority_is_refused`. HTTP/3: `lib::msg::tests::heads_from_h2_and_h3` (the h3 client crate cannot send such a request). |
| RFC 9114 §4.3.1: an intermediary converting HTTP/3 to HTTP/1.1 "MUST create a Host field if one is not present in a request by copying the value of the :authority pseudo-header field" | MUST | covered | `conformance_proxy::http2_and_http3_requests_reach_an_http11_origin_with_host_and_one_cookie` |
| RFC 9113 §8.2.3: cookie crumbs are joined with `; ` into one field for HTTP/1.1 | MUST | covered | `conformance_proxy::http2_and_http3_requests_reach_an_http11_origin_with_host_and_one_cookie`, both versions |
| RFC 9112 §2.3: an intermediary "MUST send their own HTTP-version in forwarded messages" | MUST | covered | `conformance_proxy::the_gateway_speaks_its_own_http_version_both_ways`, and the HTTP/2 and HTTP/3 requests above reach the origin as HTTP/1.1 |
| RFC 9110 §7.2: "A user agent that sends Host SHOULD send it as the first field in the header section of a request" | SHOULD | deviation | Host goes upstream where the client put it, first from every mainstream client. A `headers` edit that sets Host appends it. The order is the HTTP/1.1 writer's, `src/proto/h1/codec.rs`. |

## Expect: 100-continue

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §10.1.1: on a 100-continue expectation, an origin server MUST "send an immediate response with a final status code ... or send an immediate 100 (Continue) response"; a proxy MUST answer or begin forwarding | MUST | covered | As the origin server it is to the client, upstreamer answers 100 when the route reads the body (after the origin is reached), or a final status for a route that does not. The expectation is its own and is not forwarded. Behind a `forwardAuth` step the 100 waits for the check, and a refused request gets none: `e2e_forward_auth::a_body_waits_for_the_pass`. `e2e_proxy::expect_100_continue_is_answered_before_the_body_is_read` |

## Informational responses

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §15.2: "A proxy MUST forward 1xx responses unless the proxy itself requested the generation of the 1xx response", for 103 Early Hints (RFC 8297) | MUST (proxy) | fixed | [#87](https://github.com/GustavoWidman/upstreamer/pull/87): an origin's 103 was dropped. A proxy step with `earlyHints` passes it on to an HTTP/2 or HTTP/3 client as it arrives, a HEADERS frame ahead of the final response (RFC 9113 §8.1, RFC 9114 §4.1). The step's default, off, drops it, as a gateway may (below). A request passes on at most 8, each with a field section within `limits.maxHeadBytes`. The others are dropped and counted in `upstreamer_upstream_early_hints_dropped_total`, and a 103 after the final response is no response. `conformance_proxy::a_step_with_early_hints_passes_a_103_on_before_the_final_response`, `conformance_proxy::early_hints_are_not_passed_on_by_default`, `conformance_proxy::a_request_passes_on_eight_103s_each_within_max_head_bytes`, `conformance_proxy::a_103_after_the_final_response_is_dropped` |
| RFC 8297 §3: "a server might refrain from sending Early Hints over HTTP/1.1 ... and instead only send them to clients using HTTP/2 or HTTP/3" | none | covered | An HTTP/1.1 client gets no 103, whatever `earlyHints` says: some mishandle 1xx, and browsers act on early hints over HTTP/2 and HTTP/3 only. `conformance_proxy::an_http11_client_gets_no_103` |
| RFC 9110 §15.2, the same, for the other 1xx | MUST (proxy) | deviation | upstreamer drops an origin's 1xx other than 101 and 103, and passes the final response. A gateway answers as the origin server, which need not send 1xx, and as a client "MAY ignore unexpected 1xx responses". |
| RFC 9110 §15.2: "A client MUST be able to parse one or more 1xx responses received prior to a final response" | MUST | covered | `conformance_proxy::an_origins_early_hints_are_not_forwarded`, `conformance_proxy::a_request_passes_on_eight_103s_each_within_max_head_bytes` |
| RFC 9110 §15.2: "a server MUST NOT send a 1xx response to an HTTP/1.0 client" | MUST | covered | No 1xx is forwarded to an HTTP/1.x client, and 100 Continue answers only an HTTP/1.1 expectation: `lib::proto::h1::codec::tests::expect_continue`, `conformance_proxy::an_http11_client_gets_no_103` |

## Upgrade and WebSocket

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §7.8: "A sender of Upgrade MUST also send an "Upgrade" connection option"; RFC 6455 §4.1 handshake fields pass both ways | MUST | covered | `e2e_proxy::a_websocket_echoes_through_the_proxy`, `e2e_proxy::an_upgrade_to_another_protocol_tunnels_bytes_both_ways` |
| RFC 9110 §7.8: Upgrade is bound to no method | — | covered | `e2e_proxy::a_post_that_asks_to_upgrade_tunnels_bytes_both_ways` |
| RFC 9110 §7.8: "A server MUST ignore an Upgrade header field that is received in an HTTP/1.0 request" | MUST | covered | `conformance_proxy::an_upgrade_in_an_http10_request_is_ignored` |
| A 101 the client did not ask for is not a valid answer to its request | MUST | covered | 502: `conformance_proxy::an_invalid_response_is_answered_502` (`/switch`) |
| An error route answers with the error, never a tunnel | — | covered | `e2e_proxy::an_error_route_proxies_an_upgrade_request_without_the_upgrade` |
| RFC 9110 §7.8: "A server MUST NOT switch to a protocol that was not indicated by the client" | MUST | deviation | An origin's 101 is passed with the Upgrade it names. The origin is the server that switches; upstreamer checks only that the client asked to upgrade. |
| RFC 9110 §9.3.6: when a tunnel side closes, "the intermediary MUST attempt to send any outstanding data that came from the closed side to the other side, close both connections" | MUST | covered | `conformance_proxy::a_tunnel_delivers_what_a_side_sent_before_it_closed` |
| RFC 8441, RFC 9220: WebSocket over HTTP/2 and HTTP/3 (extended CONNECT) | — | not applicable | `SETTINGS_ENABLE_CONNECT_PROTOCOL` is not sent, so browsers open WebSockets over HTTP/1.1. |

## CONNECT

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §9.1: "An origin server that receives a request method that is unrecognized or not implemented SHOULD respond with the 501 (Not Implemented) status code"; upstreamer serves no tunnel | SHOULD | fixed | HTTP/1.1: [#27](https://github.com/GustavoWidman/upstreamer/pull/27). HTTP/2: [#41](https://github.com/GustavoWidman/upstreamer/pull/41), `e2e_h2::connect_is_not_implemented`. HTTP/3: [#85](https://github.com/GustavoWidman/upstreamer/pull/85), `conformance_h3::a_connect_request_is_not_implemented`. |
| RFC 9110 §9.3.6: "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT" | MUST | fixed | No CONNECT reaches a route: [#27](https://github.com/GustavoWidman/upstreamer/pull/27) (an origin-form HTTP/1.1 CONNECT was routed), [#41](https://github.com/GustavoWidman/upstreamer/pull/41) |
| RFC 9110 §9.3.6, RFC 9113 §8.5, RFC 9114 §4.4: what a proxy that supports CONNECT must do | — | not applicable | No CONNECT is supported. |

## Retries

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §9.2.2: "A proxy MUST NOT automatically retry non-idempotent requests"; a user agent SHOULD NOT either | MUST | covered | Without a body, on a fresh connection: `conformance_proxy::a_post_without_a_body_is_not_retried_on_a_fresh_connection`. On another origin: `conformance_proxy::a_post_without_a_body_does_not_move_to_another_origin`. With a body: `e2e_proxy::a_request_that_dies_on_a_reused_connection_is_not_retried_for_post`, `e2e_balance::a_post_with_a_body_is_not_retried_on_another_origin` |
| RFC 9110 §9.2.2: idempotent requests may be retried when nothing of the response arrived | MAY | covered | Once on a fresh connection: `e2e_proxy::a_request_that_dies_on_a_reused_connection_is_retried_for_get`. On another origin: `e2e_balance::a_get_moves_to_another_origin_when_one_refuses_connections` |
| RFC 9110 §9.2.2: "A client SHOULD NOT automatically retry a failed automatic retry" | SHOULD | deviation | A pool retries up to its `retries` (1 by default), which the operator sets. A stale pooled connection is retried once, on a fresh one. |
| RFC 9112 §9.3.2: rules for an intermediary that pipelines requests inbound | — | not applicable | An upstream connection carries one request at a time. |

## Responses the origin frames wrong

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9112 §6.3: an invalid Content-Length in a response: "the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway) response to the client" | MUST | covered | `conformance_proxy::an_invalid_response_is_answered_502` (`/lengths`, `/letters`) |
| RFC 9112 §6.3: Transfer-Encoding with Content-Length "ought to be handled as an error"; an intermediary that forwards it MUST remove Content-Length | MUST | covered | Not forwarded, 502: `conformance_proxy::an_invalid_response_is_answered_502` (`/both`) |
| RFC 9112 §6.3, RFC 9110 §8.6: a body that ends before its Content-Length is incomplete: the recipient "MUST consider the message to be incomplete and close the connection" | MUST | covered | HTTP/1.1 sees the close short of the length or without the last chunk. HTTP/2 sees the stream reset: `conformance_proxy::a_body_cut_short_by_the_origin_is_not_presented_as_complete` |
| RFC 9112 §6.3: a body ends where Content-Length says; bytes past it are not the response | MUST | covered | They reach no client, and their connection is closed: `conformance_proxy::bytes_past_an_origins_content_length_are_not_forwarded` |
| RFC 9112 §5.2: on obs-fold in a response a gateway "MUST either discard the message and replace it with a 502 (Bad Gateway) response ... or replace each received obs-fold with one or more SP octets" | MUST | covered | 502: `conformance_proxy::an_invalid_response_is_answered_502` (`/fold`) |
| RFC 9112 §5.1: "A proxy MUST remove any such whitespace [between a field name and its colon] from a response message before forwarding" | MUST (proxy) | deviation | Such a response gets 502, as obs-fold does: a head that two parsers could read two ways is not forwarded. `conformance_proxy::an_invalid_response_is_answered_502` (`/space`) |
| RFC 9113 §8.1.1: an HTTP/2 request whose content-length does not match its DATA is malformed and "MUST NOT" be forwarded | MUST | covered | `h2spec::h2spec_passes_on_a_local_route_and_a_proxied_route` (§8.1.2.6 on a proxied route), `lib::proto::h2::tests::data_has_to_add_up_to_the_declared_length` |
| RFC 9114 §4.1.2: the same for HTTP/3 | MUST | covered | The stream is reset with H3_MESSAGE_ERROR ([#35](https://github.com/GustavoWidman/upstreamer/pull/35)): `e2e_h3::malformed_requests_are_reset_with_h3_message_error` |

## Trailers

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §6.5.1: "A recipient MUST NOT merge a trailer field into a header section unless ..." | MUST | covered | Trailers are never merged. Between HTTP/1.1 peers they pass byte for byte: `e2e_proxy::a_chunked_response_passes_through_byte_identical`, `e2e_proxy::a_chunked_request_passes_through_byte_identical` |
| RFC 9110 §6.5.1: trailers across protocol versions are "in most cases ... simply discarded" | — | deviation | Discarded toward HTTP/2, HTTP/3 and HTTP/1.0 clients, and from HTTP/2 and HTTP/3 request bodies. Forwarding them would need trailer frames in the HTTP/2 and HTTP/3 writers. No TE: trailers is sent to an origin, so none is promised them. |

## Gateway failures and Date

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §15.6.3: 502 when the gateway "received an invalid response from an inbound server" | — | covered | Refused connection: `conformance_proxy::an_origin_that_refuses_the_connection_is_answered_502`. Invalid response: `conformance_proxy::an_invalid_response_is_answered_502`. Through error routes: `e2e_proxy::upstream_failures_go_through_the_error_routes` |
| RFC 9110 §15.6.5: 504 when the gateway "did not receive a timely response from an upstream server" | — | covered | Dial timeout: `conformance_proxy::an_origin_that_does_not_take_the_connection_in_time_is_answered_504` (Linux). Response-header timeout: `e2e_proxy::upstream_failures_go_through_the_error_routes` |
| RFC 9110 §15.6.4: 503 with Retry-After when no origin of a pool may be picked | — | covered | `e2e_balance::a_pool_with_no_origin_left_answers_503_with_retry_after_through_an_error_route` |
| RFC 9110 §15.5.20: "A proxy MUST NOT generate a 421 response" | MUST (proxy) | not applicable | A gateway is the origin server for its hosts. Its 421 to a TLS request that names no site is the origin server's answer. |
| RFC 9110 §6.6.1: a recipient that forwards a response without a Date "MUST record the time it was received and append a corresponding Date header field" | MUST | fixed | [#18](https://github.com/GustavoWidman/upstreamer/pull/18), `e2e_proxy::a_response_without_a_date_is_forwarded_with_one`, `e2e_h2::a_proxied_response_without_a_date_is_forwarded_with_one` |
| RFC 9110 §6.6.1: an origin server "MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses" | MUST | covered | For upstreamer's own answers: `e2e_h2::head_sends_the_length_and_no_body` |

## Forwarding fields

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| X-Forwarded-For from an untrusted peer is replaced by the peer's address, so a client cannot plant one | — | covered | `e2e_proxy::the_origin_gets_the_clients_request_with_forwarding_fields`, `e2e_trust::an_untrusted_peers_headers_change_nothing` |
| Behind trusted proxies, the client is the rightmost untrusted address, and the chain the peer sent is extended with the peer | — | covered | `e2e_trust::x_forwarded_for_gives_its_rightmost_untrusted_address`, `e2e_trust::a_trusted_peers_cf_connecting_ip_is_the_client`, `e2e_trust::x_real_ip_is_the_client_of_a_trusted_peer`, `e2e_trust::http2_requests_resolve_the_client_too` |
| X-Forwarded-Proto and X-Forwarded-Host name the client's scheme and host | — | covered | `e2e_proxy::the_origin_gets_the_clients_request_with_forwarding_fields` |
| A proxy step's request edits reach its own origin only, not one an error route proxies to | — | fixed | [#21](https://github.com/GustavoWidman/upstreamer/pull/21), `e2e_proxy::an_error_route_forwards_the_clients_request_with_one_via` |
| X-Real-IP names the client on every request, replacing one the client sent | — | covered | `conformance_proxy::forged_client_address_fields_reach_the_origin_as_the_clients_address`, `conformance_proxy::only_x_real_ip_is_added_to_a_request_without_client_address_fields` (HTTP/1.1, HTTP/2, HTTP/3) |
| The de facto client address fields an origin may read (CF-Connecting-IP, True-Client-IP, X-Client-IP, Client-IP, Fastly-Client-IP, X-Cluster-Client-IP, X-Forwarded, Forwarded-For) name the client when the request carries them, and are not added when it does not | — | covered | `conformance_proxy::forged_client_address_fields_reach_the_origin_as_the_clients_address`, `conformance_proxy::only_x_real_ip_is_added_to_a_request_without_client_address_fields` (HTTP/1.1, HTTP/2, HTTP/3) |
| A request field that spells a field the step writes with `_` for a `-` (`X_Forwarded_For`, `X_Real_IP`, `CF_Connecting_IP`) does not reach the origin: a server that hands fields to its application as CGI variables reads both spellings as one name (the class of CVE-2015-0219) | — | fixed | [#112](https://github.com/GustavoWidman/upstreamer/pull/112): such fields passed untouched beside the fields the step wrote. `conformance_proxy::underscore_spellings_of_forwarding_fields_do_not_reach_the_origin` (HTTP/1.1, HTTP/2, HTTP/3), `conformance_proxy::underscore_spellings_pass_with_the_fields_a_step_does_not_write`, `plan::tests::an_underscore_spelling_names_the_field_it_would_be_read_as` |
| Behind trusted proxies, the client address fields keep the client the trusted peer vouched for | — | covered | `e2e_trust::client_address_fields_name_the_client_a_trusted_peer_vouched_for` |
| A step's `headers` edit wins over the client address fields, and `clientAddressHeaders = false` passes them as the client sent them | — | covered | `conformance_proxy::a_steps_headers_override_the_client_address_fields`, `conformance_proxy::client_address_headers_off_passes_the_clients_fields_unchanged` |
| RFC 7239 §4: Forwarded; "A proxy MAY remove all "Forwarded" header fields from a request" | MAY | covered | A proxy step removes Forwarded: `conformance_proxy::forged_client_address_fields_reach_the_origin_as_the_clients_address`. Rewriting it would repeat what X-Forwarded-For, -Proto and -Host carry, and upstreamer does not read it from a trusted peer (`docs/trusted-proxies.md`). With `clientAddressHeaders = false` a client's passes unchanged. |
| RFC 7239 §5.2, §8.3: `for` and `by` "SHOULD contain an obfuscated identifier" by default | SHOULD | not applicable | No Forwarded is generated. |

## Basic authentication

A site with a `basicAuth` step is the server that authenticates (RFC 9110 §11, RFC 7617).

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9110 §11.6.1: "A server generating a 401 (Unauthorized) response MUST send a WWW-Authenticate header field containing at least one challenge" | MUST | covered | Also when an error route answers with 401: `e2e_basic_auth::whoever_is_no_user_gets_a_401_and_the_origin_nothing`, `e2e_basic_auth::a_refusal_goes_through_the_error_routes_without_the_password` |
| RFC 7617 §2: "The authentication parameter 'realm' is REQUIRED" | MUST | covered | Always sent, as a quoted string: `plan::compile::auth::basic::tests::a_step_has_what_it_says` |
| RFC 7617 §2.1: `charset`, whose "only allowed value is "UTF-8"" | MAY | covered | Always sent: `e2e_basic_auth::whoever_is_no_user_gets_a_401_and_the_origin_nothing` |
| RFC 7617 §2: the scheme is matched case-insensitively | MUST | covered | `auth::basic::tests::one_field_with_a_name_and_a_password_is_taken` |
| RFC 7617 §2: "the first colon in a user-pass string separates user-id and password from one another; text after the first colon is part of the password" | MUST | covered | `auth::basic::tests::one_field_with_a_name_and_a_password_is_taken`. A name with a colon in the config is an error. |
| RFC 7617 §2: "The user-id and password MUST NOT contain any control characters" | MUST | covered | Such a login is a 401 without a hash: `auth::basic::tests::one_field_with_a_name_and_a_password_is_taken` |
| RFC 7617 §2.1: "For the user-id, recipients MUST support all characters defined in the "UsernameCasePreserved" profile", and for the password those of "OpaqueString" | MUST | deviation | Any UTF-8 is taken and compared byte by byte, without normalization: a hash was made of bytes, and a name that is written in another form is another name. A name in the config may not start with `$` or have two of them, so that a hash in the wrong place is not taken for one and shown in an error, and may have no character that nobody sees (`Default_Ignorable_Code_Point`, white space other than the space): `plan::compile::auth::basic::tests::invalid_steps_fail_without_showing_a_value`. |
| RFC 9110 §11.6.2, §5.3: one `Authorization` field, which is not a list | MUST | covered | A request with two gets 401: `e2e_basic_auth::whoever_is_no_user_gets_a_401_and_the_origin_nothing` |
| RFC 7617 §4: "servers ought to avoid storing user passwords in plaintext or as unsalted digests" | | covered | Only bcrypt and argon2id hashes are taken: `auth::password::tests::what_is_no_hash_is_refused_without_a_word_of_it` |
| RFC 7617 §4: Basic "SHOULD NOT be used (without enhancements such as HTTPS [RFC2818]) to protect sensitive or valuable information" | SHOULD | deviation | A site without TLS may have the step, as TLS may end in front of upstreamer. config.md says what a password without TLS is worth. |

## Proxy rules that do not apply to a gateway

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| RFC 9112 §9.3: "A proxy server MUST NOT maintain a persistent connection with an HTTP/1.0 client" | MUST (proxy) | not applicable | The rule guards a client's chosen proxy against HTTP/1.0 Keep-Alive forwarded blindly. upstreamer keeps an HTTP/1.0 connection only when the client asks with `Connection: keep-alive`, and never forwards Keep-Alive. |
| RFC 9113 §8.3.1: "An intermediary that forwards a request over HTTP/2 MUST construct an ":authority"" | MUST | not applicable | Origins are HTTP/1.1. |
