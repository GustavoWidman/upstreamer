# Feature interactions

Most features work alone and have their own tests. The bugs that are left tend to sit where
two of them meet: one feature assumes something another one breaks. No RFC describes those
meetings, so a protocol conformance check does not find them. This ledger lists the
combinations of features, protocols and lifecycle events whose interaction is not obviously
independent. Each row says what should happen, where that is promised, and the test that
fails if it stops happening.

Rows are ranked by blast radius. First come combinations an anonymous client on a public port
can trigger, then lifecycle events meeting live traffic, then what a config can do to itself.

Status:

- **covered**: the behavior holds, and the named test fails if it breaks.
- **fixed**: the behavior did not hold. The linked pull request makes it hold, and its test is
  the evidence.
- **deviation**: the behavior differs from what one might expect, on purpose, for the reason
  given.

Tests are named `file::test`. `interactions` is `tests/conformance_interactions.rs`, and a
`src/` path is a unit test of that module. RFC 9110, 9111, 9112, 9113 and 9114 are HTTP
semantics, caching, HTTP/1.1, HTTP/2 and HTTP/3.

## What a client can trigger

| combination | expected, and where it is promised | status | evidence |
|---|---|---|---|
| Upgrade request × error route that proxies | The error route answers with the error and never with a tunnel. `Upgrade` and `Connection` are hop-by-hop, so the error route's origin is not asked to upgrade (RFC 9110 §7.6.1, §7.8). | fixed | [#17](https://github.com/GustavoWidman/upstreamer/pull/17), `e2e_proxy::an_error_route_proxies_an_upgrade_request_without_the_upgrade` |
| Upgrade request × local answer (`respond`, `files`, `redirect`) | The Upgrade is ignored, the page is answered and the connection stays HTTP/1.1 (RFC 9110 §7.8 lets a server ignore it). | covered | `interactions::an_upgrade_a_local_route_answers_gets_the_page_and_keeps_its_connection` |
| Upgrade × `encode` | The 101 carries no Content-Encoding, since a 1xx has no content (RFC 9110 §15.2), and the tunnel's bytes pass unchanged. | covered | `interactions::an_upgrade_through_an_encode_step_tunnels_uncompressed` |
| Upgrade × pool retries | An upgrade request without a body can be replayed, so a refused attempt moves to the next origin and the tunnel opens there (config.md, "Retries and failure"). | covered | `interactions::an_upgrade_moves_to_the_next_origin_of_a_pool_when_one_refuses` |
| Upgrade × request body | Any method may upgrade. The body goes upstream before the tunnel's bytes (RFC 9110 §7.8). | covered | `e2e_proxy::a_post_that_asks_to_upgrade_tunnels_bytes_both_ways` |
| Upgrade × access log | A tunnel is logged once, when it closes (config.md, `accessLog`). | covered | `access_log::a_websocket_tunnel_is_logged_once_it_closes` |
| Upgrade fields × HTTP/2 | Connection-specific fields make an HTTP/2 request malformed (RFC 9113 §8.2.2). Only HTTP/1.1 upgrades. | covered | `src/proto/h2/tests.rs::malformed_requests_are_reset_and_the_connection_goes_on` |
| Error route that proxies × request body | The failed request's body is not forwarded, and the error origin is not told of one. The unread body is skipped, so the next request on the connection parses (`MAX_DRAIN` in `src/proto/h1/server.rs`). | covered | `interactions::an_error_route_that_proxies_keeps_the_failed_requests_body_from_its_origin` |
| Error route that proxies × the failed proxy step's request edits | One Via per hop (RFC 9110 §7.6.3). The failed step's header edits stay with its own origin. | fixed | [#21](https://github.com/GustavoWidman/upstreamer/pull/21), `e2e_proxy::an_error_route_forwards_the_clients_request_with_one_via` |
| Error route that proxies × the file server's 405 | The origin's own `Allow` stands. The file server's `Allow: GET, HEAD` goes only on a 405 answered locally (RFC 9110 §15.5.6). | fixed | [#20](https://github.com/GustavoWidman/upstreamer/pull/20), `e2e_proxy::a_405_from_files_names_the_methods_files_answer_only_when_answered_locally` |
| Rate limit × `Expect: 100-continue` | A refused request never gets 100 Continue (RFC 9110 §10.1.1). Its connection closes, since the body the client holds back cannot be skipped. | covered | `interactions::a_refused_request_that_expects_100_continue_never_gets_it` |
| Body limit × `Expect: 100-continue` | A declared length over the limit gets 413 and never 100 Continue (RFC 9110 §10.1.1), and its connection closes. One within the limit is told to go on. | covered | `e2e_max_body::a_body_that_is_too_large_is_refused_without_100_continue` |
| Body limit × error route | 413 goes through the error routes, for a declared and an undeclared length. An error route that proxies sends its origin no body (config.md, "Request body limits"). | covered | `e2e_max_body::an_error_route_answers_a_body_that_is_too_large` |
| Body limit × pool retries, passive health and metrics | A body cut off at its limit is not sent to another origin, ejects no origin and is in no upstream metric (config.md, "Request body limits"). | covered | `e2e_max_body::a_body_that_is_too_large_says_nothing_about_its_origin` |
| Body limit × HTTP/2 and HTTP/3 bodies of undeclared length | DATA is counted as it streams. The stream gets 413, the origin's connection closes, and the client's connection serves the next request (config.md, "Request body limits"). | covered | `e2e_max_body::an_http2_or_http3_body_passes_up_to_its_limit_and_its_connection_outlives_a_refusal`, `e2e_max_body::an_http2_body_that_grows_past_its_limit_closes_its_origins_connection_only` |
| Body limit × an origin that answers early | An answer that arrived before the body went over is passed on. An interim response is no answer, so the client gets 413 at once (config.md, "Request body limits"). | covered | `e2e_max_body::an_answer_the_origin_gave_before_the_limit_was_passed_stands`, `e2e_max_body::an_interim_response_is_no_answer_to_wait_for` |
| Rate limit × error route | 429 goes through the error routes with `{err.retry_after}` and `Retry-After` (config.md, "Rate limits"). | covered | `e2e_limit::a_client_over_its_burst_gets_429_with_retry_after_and_the_error_route_sees_it` |
| Rate limit × trusted proxies | Every client a trusted peer forwards has a bucket of its own (config.md, "Trusted proxies"). | covered | `interactions::the_client_a_trusted_proxy_names_has_a_rate_limit_bucket_of_its_own` |
| Hash balancing × trusted proxies | The hash key reads the forwarded client, so each client sticks to one origin and clients spread over the pool (config.md, "Trusted proxies"). | covered | `interactions::a_hash_balance_keys_on_the_client_a_trusted_proxy_names` |
| Trusted proxies × `X-Forwarded-For` sent upstream | The trusted chain is sent, then the peer. An untrusted peer's header changes nothing. | covered | `e2e_trust::x_forwarded_for_gives_its_rightmost_untrusted_address`, `e2e_trust::an_untrusted_peers_headers_change_nothing` |
| Trusted proxies × access log | `remote_ip` is the forwarded client. | covered | `e2e_trust::the_access_log_names_the_forwarded_client` |
| Trusted proxies × HTTP/2 | Resolved the same way as on HTTP/1.1. | covered | `e2e_trust::http2_requests_resolve_the_client_too` |
| Pool with no origin to pick × error route | 503 with `Retry-After`, through the error routes, with `{err.retry_after}` (config.md, "Retries and failure"). | covered | `e2e_balance::a_pool_with_no_origin_left_answers_503_with_retry_after_through_an_error_route` |
| Retries × request body | A request with a body is never replayed on another origin or on a fresh connection (config.md, "Retries and failure"). | covered | `e2e_balance::a_post_with_a_body_is_not_retried_on_another_origin`, `e2e_proxy::a_request_that_dies_on_a_reused_connection_is_not_retried_for_post` |
| `encode` × HEAD answered by an origin | The HEAD gets the GET's Content-Encoding, suffixed ETag and Vary (RFC 9110 §9.3.2). | fixed | [#19](https://github.com/GustavoWidman/upstreamer/pull/19), `e2e_sites::a_head_gets_the_compression_fields_of_its_get_from_a_file_and_from_an_origin` |
| `encode` × 304, from files or an origin | A 304 that revalidates a compressed answer carries that representation's ETag and Vary (RFC 9110 §15.4.5). | fixed | [#19](https://github.com/GustavoWidman/upstreamer/pull/19), `e2e_sites::a_304_names_the_compressed_representation_it_revalidates` |
| `encode` × an origin answer that is encoded, partial or `no-transform`; × a file range | These are left as they are (RFC 9111 §5.2.2.6). A range of a compressible file varies on Accept-Encoding. | covered | `interactions::compression_leaves_encoded_partial_and_no_transform_answers_as_they_are` |
| `encode` × event stream | Not buffered, not compressed (`compressible` in `src/encode.rs`). | covered | `e2e_sites::heimdall_event_stream_is_not_buffered_or_compressed` |
| `encode` × HTTP/1.0 client | The compressed body is delimited by the close, since HTTP/1.0 has no chunked coding (RFC 9112 §6.1). | covered | `interactions::an_http_1_0_client_gets_a_compressed_body_delimited_by_the_close` |
| `encode` × precompressed sidecar | The sidecar is preferred, with its own ETag, and its `Vary` is merged with the route's. | covered | `e2e_sites::portfolio_pages_are_negotiated_compressed_and_varied` |
| Site choice × HTTP/3 `:authority` | The host that picks the site and the Host the origin reads agree. An authority with userinfo is refused (RFC 9114 §4.3.1). | fixed | [#33](https://github.com/GustavoWidman/upstreamer/pull/33), `e2e_h3::an_authority_with_userinfo_is_refused_before_it_picks_a_site` |
| Site choice × HTTP/2 `:authority` and Host | A Host that differs from `:authority`, or that is no authority, gets 400 (RFC 9113 §8.3.1). | covered | `src/proto/h2/tests.rs::requests_that_cannot_be_routed_start_with_their_status` |
| Site choice × HTTP/1.1 absolute-form target | The target's authority picks the site and replaces Host (RFC 9112 §3.2.2). | covered | `interactions::an_absolute_form_target_picks_the_site_and_the_host_its_origin_reads` |
| Early answer × unread HTTP/2 body | Flow-control windows are given back, the rest is dropped up to a point, and the connection goes on (RFC 9113 §8.1). | covered | `src/proto/h2/tests.rs::the_rest_of_a_request_is_dropped_after_its_answer_up_to_a_point` |
| Early answer × unread HTTP/3 body | The core keeps serving while the body is still coming. | covered | `e2e_h3::a_body_left_unread_while_more_is_coming_leaves_the_core_serving` |
| Alt-Svc × listeners | Only TLS sites with HTTP/3 advertise it, only on HTTP/1.1 and HTTP/2, and each names the port of the address the client reached (RFC 7838 §2). | fixed | [#40](https://github.com/GustavoWidman/upstreamer/pull/40), `e2e_h3::each_address_of_an_http3_site_advertises_its_own_port`, `e2e_h3::alt_svc_on_tls_responses_of_http3_sites_only` |
| Proxy × event stream × HTTP/2 | Events flow one by one. A reset closes the origin's connection. | covered | `e2e_h2::an_event_stream_flows_event_by_event_and_a_reset_closes_its_origin` |
| `earlyHints` × HTTP/1.1 client | No 103 reaches it, whatever the step says (RFC 8297 §3, config.md "Proxying, balancing and health"). | covered | [#87](https://github.com/GustavoWidman/upstreamer/pull/87), `conformance_proxy::an_http11_client_gets_no_103` |
| Cached response × `encode` | Stored once, as the origin sent it, and compressed for each client by what it accepts (config.md, "Response cache"). | covered | `e2e_cache::a_hit_is_encoded_for_each_client_and_stored_once` |
| Cached response × `headers`, `requestHeaders` | Response edits apply to hits, and are not stored. What request edits tell the origin keeps answers apart; the client's address does not. | covered | `e2e_cache::response_headers_are_edited_on_hits_too`, `e2e_cache::what_request_headers_set_keeps_answers_apart`, `e2e_cache::a_client_address_in_request_headers_is_not_part_of_the_key` |
| Cached response × rate limit | A hit takes a token. The 429 is not stored. | covered | `e2e_cache::a_hit_takes_from_a_limit_and_its_refusal_is_not_stored` |
| Cached response × error routes | An error route answers only where no stored response may stand in, and its answer is not stored. | covered | `e2e_cache::error_routes_answer_where_no_stored_response_can` |
| Cached response × trusted proxies | Clients of a trusted proxy share a response, and the log names each of them. A response that varies on the client's address is not stored. | covered | `e2e_cache::clients_of_a_trusted_proxy_share_a_response`, `e2e_cache::a_response_that_varies_on_the_clients_address_is_not_stored` |
| Cached response × `Authorization` | Neither read nor stored, nor waited for, unless the origin shares it (RFC 9111 §3.5). | covered | `e2e_cache::authorization_reads_and_stores_only_what_the_origin_shares`, `e2e_cache::a_request_with_authorization_joins_only_what_it_may_read` |
| Cached response × `Cookie` | `ttl` covers no request with a cookie of the client's. One that the config writes keeps answers apart, one that it removes does not count (config.md, "Response cache"). | covered | `e2e_cache::ttl_does_not_cover_requests_with_a_cookie`, `e2e_cache::ttl_covers_the_cookies_the_config_decides`, `e2e_cache::requests_with_a_cookie_are_not_answered_one_after_the_other` |
| Cache fill × a client that leaves or a stream that is reset | A request that waits asks in its place. | covered | `e2e_cache::a_waiting_request_takes_over_from_a_client_that_left`, `e2e_cache::a_stream_that_is_reset_leaves_its_place_to_the_next` |
| Cache fill × a slow client or a stalled origin | Others wait 5 seconds at most and ask for themselves (config.md, "Response cache"). | covered | `e2e_cache::an_origin_that_stalls_in_a_body_holds_up_no_one_else_for_long` |
| Eviction × a hit that a client reads slowly | The memory it reads from is not given to other responses. | covered | `e2e_cache::a_slow_client_gets_its_response_whole_while_the_cache_turns_over` |
| Upgrade × cached step | The tunnel opens, and the log has no cache result for it. | covered | `e2e_cache::a_tunnel_through_a_cached_step_is_none_of_the_caches` |

## What a lifecycle event meets

| combination | expected, and where it is promised | status | evidence |
|---|---|---|---|
| Handover pause × HTTP/1.1 keep-alive | From the pause on, each response closes its connection. A failed handover resumes keep-alive (architecture.md, "Replacing the running program"). | fixed | [#16](https://github.com/GustavoWidman/upstreamer/pull/16), `src/runtime/mod.rs::a_paused_core_closes_each_connection_it_answers_until_it_resumes` |
| Stop × a request that arrived on an idle connection | It is answered with `Connection: close`, not dropped with the idle connections. | fixed | [#16](https://github.com/GustavoWidman/upstreamer/pull/16), `src/proto/h1/server.rs::a_request_that_arrived_is_answered_while_idle_connections_close` |
| Stop × open tunnel | The tunnel runs until `timeouts.shutdown`, is cut there, and the process exits 0 (config.md, `timeouts`). | covered | `interactions::a_tunnel_open_at_a_stop_runs_until_the_shutdown_deadline` |
| Handover × open tunnel | An HTTP/1.1 tunnel to a cleartext origin moves to the new process with its TLS session, its buffered bytes and its accounting; neither end notices, and the old process exits without waiting for it (config.md, "Upgrading without a restart"). | covered | `e2e_upgrade::a_cleartext_tunnel_moves_to_the_new_process_with_what_it_holds`, `e2e_upgrade::a_tls13_tunnel_moves_to_the_new_process_and_updates_its_keys_there`, `e2e_upgrade::a_tls12_tunnel_moves_to_the_new_process_with_what_it_holds` |
| Handover × tunnel that cannot move | A tunnel to a TLS origin, one the new process refuses, and every tunnel when the new program takes none, runs on in the old process until its shutdown deadline, while new connections reach the new process. | covered | `e2e_upgrade::a_tunnel_to_a_tls_origin_stays_in_the_old_process`, `e2e_upgrade::a_tunnel_the_new_process_refuses_stays_in_the_old_one`, `e2e_upgrade::a_tunnel_stays_in_the_old_process_when_the_new_program_takes_none` |
| Reload × open tunnel | The tunnel is untouched. The next request uses the new config (architecture.md, "Threads and reload"). | covered | `interactions::a_tunnel_outlives_a_reload_and_the_next_request_sees_the_new_config` |
| Reload × HTTP/1.1, HTTP/2 and HTTP/3 under load | No request fails (config.md, "Running it"). | covered | `lifecycle::fifty_reloads_under_mixed_h1_h2_h3_load_fail_no_request`, `e2e_proxy::reloads_under_keep_alive_load_lose_no_request` |
| Handover × every protocol under load | No request fails. Requests in flight finish on the old process. | covered | `e2e_upgrade::a_replaced_program_takes_over_under_load_without_failing_a_request`, `e2e_upgrade::requests_in_flight_finish_on_the_old_process_while_the_new_one_serves` |
| Handover × TLS sessions | A session of the old process resumes on the new one. | covered | `e2e_upgrade::a_tls_session_of_the_old_process_resumes_on_the_new_one` |
| Handover × rate-limit buckets, health, pooled connections, metrics | All start fresh in the new process. | deviation | The new process shares no memory with the old one. Only sockets and ticket keys are handed over, as config.md says in "Upgrading without a restart". |
| Handover × ACME order in progress | The new process orders again, and the old one's pending validation ends when it drains. | deviation | Only the main process orders certificates (`src/runtime/control.rs`, after promotion), because the CA's validation requests reach whichever process accepts them. The cost is one more order at the CA. |
| Reload × rate-limit buckets | Buckets are kept when the step's site, position, key and size are unchanged (config.md, "Rate limits"). | covered | `e2e_limit::a_reload_keeps_the_buckets_of_an_unchanged_limit_and_resets_a_changed_one` |
| Reload × pooled upstream connections | Kept for the origins that stay. | covered | `e2e_proxy::a_reload_keeps_the_pooled_connections_of_origins_that_stay` |
| Reload × an active check that goes away | The check's verdict is withdrawn and the origin is back in rotation. A reload that keeps the check keeps its verdict. | fixed | [#23](https://github.com/GustavoWidman/upstreamer/pull/23), `e2e_balance::an_origin_a_reload_stops_probing_comes_back_into_rotation` |
| Reload × discovered endpoints | A reload serves the endpoints the source last reported, not an empty pool. | covered | `src/runtime/control.rs::a_reload_keeps_the_endpoints_a_source_reported` (`kubernetes` feature) |
| Discovery change × requests in flight | A rollout restart of the discovered workload under load fails no request. | covered | `tests/kubernetes/proxy.sh` (the kind job's `proxy` stage) |
| Reload × ACME validation in progress | The answers an order published before the reload are still served after it, to HTTP-01 and to TLS-ALPN-01 handshakes. | covered | `src/runtime/control.rs::a_reload_answers_the_validations_of_orders_under_way` |
| Reload × metrics | Counts stay exact across reloads (config.md, "Metrics"). | covered | `e2e_metrics::counts_stay_exact_while_four_clients_run_through_fifty_reloads` |
| Reload × access log rotation | A reload reopens the files (architecture.md, "Access logs"). | covered | `access_log::a_reload_after_a_rename_starts_a_new_file` |
| Reload that removes a listener × its open connections | The other connections keep working. | covered | `lifecycle::a_reload_adds_and_removes_listeners_while_other_connections_keep_working` |
| Certificate reload × TLS | Certificates rotate. A broken pair keeps the last good one (config.md, `tls`). | covered | `lifecycle::certificates_rotate_on_reload_and_a_broken_pair_keeps_the_last_good_one` |
| Stop × HTTP/2 and HTTP/3 | GOAWAY is sent and open streams finish. | covered | `e2e_h2::sigterm_sends_goaway_and_lets_open_streams_finish`, `e2e_h3::drain_sends_goaway_and_finishes_open_requests` |
| Reload × `workers` | A changed worker count applies at the next restart or handover, and the reload warns. | deviation | Cores are threads pinned at start, and their sockets, pools and buffers are per core (`reload` in `src/runtime/control.rs`). |
| Reload × response cache | Kept, unless `cache.size` changes. A response under way to the replaced store reaches its client whole. | covered | `e2e_cache::a_reload_keeps_the_cache_and_one_of_another_size_starts_empty`, `e2e_cache::a_response_under_way_survives_the_store_it_was_meant_for` |
| Handover × response cache | The new process starts with an empty one, and the old one gives its memory up at the handover, not when it has drained. | covered | `e2e_upgrade::the_old_process_gives_its_cache_up_when_the_new_one_takes_over` |
| Stop × a cache fill and a revalidation in the background | The process does not wait for the revalidation. | covered | `e2e_cache::a_stop_ends_the_process_with_a_fill_and_a_revalidation_under_way` |

## What a config can do to itself

| combination | expected, and where it is promised | status | evidence |
|---|---|---|---|
| `error` step inside an error route | It answers its own status with no body, since error routes do not run twice (config.md, "Error routes"). | fixed | [#20](https://github.com/GustavoWidman/upstreamer/pull/20), `e2e_proxy::an_error_step_inside_an_error_route_answers_the_status_it_names` |
| HTTP-01 validation × empty `listen.http` | `check` rejects it, since nothing would answer the tokens (config.md, "Certificates"). | fixed | [#25](https://github.com/GustavoWidman/upstreamer/pull/25), `check::http_01_validation_without_a_plain_listener_is_rejected` |
| HTTP-01 tokens × the HTTP-to-HTTPS redirect | The token is answered before the redirect, and every other path is redirected (acme.md). | covered | `e2e_acme::before_issuance_a_site_serves_a_self_signed_certificate_and_the_redirect` |
| A plain site's host × a TLS site's redirect on the same listener | Two sites cannot answer one host there. `check` names both. | covered | `check::a_duplicate_host_on_a_listener_is_rejected` |
| Constant-key `limit` × `metrics` endpoint | `check` warns, since every scrape would draw on the bucket the rest of the traffic drains (config.md, "Rate limits"). | covered | `src/plan/compile.rs::a_constant_limit_without_a_when_before_a_metrics_step_warns` |
| Header operations × framing and `Content-Encoding` | Rejected, so a step can neither break framing nor label a body with a coding compression did not apply (config.md, "Actions"). | covered | `check::a_framing_header_op_is_rejected`, `interactions::a_step_cannot_label_a_body_with_a_coding_compression_did_not_apply` |
| Two steps × one origin with different idle timeouts | An error: the idle timeout belongs to the origin, as its probe does (config.md, "Proxying, balancing and health"). | covered | `check::conflicting_idle_timeouts_on_one_origin_are_rejected` |
| `earlyHints` × site headers, `headers` steps, `encode` | They edit the final response only. A 103 goes on as the origin sent it, without the fields for one hop (config.md, "Proxying, balancing and health"). | covered | [#87](https://github.com/GustavoWidman/upstreamer/pull/87), `conformance_proxy::the_steps_that_edit_a_response_leave_its_103s_alone` |
| `earlyHints` × error routes | An error route answers with a final response only. A 103 the failed step passed on stays with the client, and the error route's own origin passes none on. | covered | [#87](https://github.com/GustavoWidman/upstreamer/pull/87), `conformance_proxy::an_error_route_answers_after_the_103_of_the_step_that_failed` |
| `earlyHints` × retries | A request that passed a 103 on is not retried, on a fresh connection or on another origin. Its failure is answered, so a request moved to another origin never carries the hints of the attempt it left. | deviation | A 103 cannot be taken back, and the client holds its hints for the response of the origin that sent them. Holding 103s until an attempt can no longer be retried would make them arrive with the final response on every pool, since pools retry once by default. `conformance_proxy::a_request_that_passed_a_103_on_stays_on_its_origin` |
| `cache` in an error route | Rejected: the answer belongs to the request that failed (config.md, "Response cache"). | covered | `src/plan/compile/cache.rs::what_cannot_be_cached_is_an_error` |
| Two cached steps × one URL | Steps that send the origin other requests, or that keep its responses for other times, share nothing. An unsafe request through any `proxy` step of the site invalidates for all of them. | covered | `e2e_cache::steps_that_send_other_requests_for_one_url_share_nothing`, `e2e_cache::a_step_does_not_serve_what_the_ttl_of_another_stored`, `e2e_cache::a_change_through_any_step_of_the_site_removes_what_is_stored` |
