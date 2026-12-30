# Caching conformance

How a `proxy` step with `cache` meets the clauses of RFC 9111 that bind a shared cache, RFC 5861
(`stale-while-revalidate`, `stale-if-error`) and RFC 9211 (`Cache-Status`).

`src/cache/policy.rs` decides what may be stored, how long it is fresh, how old it is, when it may
be served stale, how a 304 updates it, and which requests it answers. These are pure functions with
unit tests. `src/cache/answer.rs` applies them to requests. What it sends to the origin and to the
client is tested through the running program.

## Reading the table

- **Level** is the requirement's keyword: MUST (MUST NOT included), SHOULD (SHOULD NOT), MAY.
  *definition* marks a rule the RFC states without a keyword, kept because a cache that got it
  wrong would reuse what it may not.
- **Status**: *covered* means a test holds the behavior; *deviation* means the rules
  deliberately do otherwise, for the reason given; *n/a* means the requirement does not bind
  them, for the reason given. For a MAY, the row records which way the rules go.
- **Evidence** names the test that fails if the behavior breaks. Those named `e2e::` are in
  `tests/e2e_cache.rs` and go through the running program. The others are in
  `src/cache/policy/tests.rs`; most are tables with a row per rule, named by its section.
  *any exchange* is `any_input::the_rules_hold_for_any_exchange_and_clock`, which checks the
  properties of `src/cache/policy/harness.rs` on generated messages and clocks. The
  `cache_policy` fuzz target checks the same ones.

## RFC 9111

### §1.2.2 Delta seconds

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "If a cache receives a delta-seconds value greater than the greatest integer it can represent, or if any of its subsequent calculations overflows, the cache MUST consider the value to be 2147483648 (2^31) or the greatest positive integer it can conveniently represent." | MUST | covered | 2^31, for values, for ages and for their sums: `freshness_lifetimes`, `ages_on_arrival_and_after`; *any exchange* with clocks at both ends of `i64` |

### §3 Storing responses

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "A cache MUST NOT store a response to a request unless: the request method is understood by the cache" | MUST | covered | Only the answer to a GET is stored: `requests_by_what_the_cache_does_with_them` |
| "the response status code is final" | MUST | covered | `every_stored_status_is_stored_with_explicit_freshness` (every code from 100 to 599) |
| "if the response status code is 206 or 304, or the must-understand cache directive (see Section 5.2.2.3) is present: the cache understands the response status code" | MUST | covered | Neither 206 nor 304 is stored as such (with `cache.slice` the parts of a 206 are), and only statuses in a fixed list are, all of them understood: `every_stored_status_is_stored_with_explicit_freshness`, `responses_that_are_not_stored` |
| "the no-store cache directive is not present in the response" | MUST | covered | In any case, on any line: `responses_that_are_not_stored`; *any exchange* |
| "if the cache is shared: the private response directive is either not present or allows a shared cache to store a modified response" | MUST | covered | Never stored with `private`: `responses_that_are_not_stored`; *any exchange* |
| "if the cache is shared: the Authorization header field is not present in the request (see Section 11.6.2 of [HTTP]) or a response directive is present that explicitly allows shared caching" | MUST | covered | `responses_to_requests_with_authorization`; *any exchange* |
| "the response contains at least one of the following": `public`, Expires, `max-age`, `s-maxage`, an extension that allows it, or a heuristically cacheable status | MUST | deviation | A lifetime that the config names for a 302 or a 307 counts as the origin's word, since a gateway speaks for its origin (RFC 9110 §3.7): `the_configured_lifetime_is_for_responses_that_state_none`. So does `X-Accel-Expires`, which an origin sends to its own reverse proxy: the 302 with it in the same test |

### §3.1, §3.2 Stored fields and their update

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "The Connection header field and fields whose names are listed in it are required by Section 7.6.1 of [HTTP] to be removed before forwarding the message." | MUST | covered | For a 304: `a_304_replaces_fields_but_not_those_of_the_body_or_the_hop` |
| "Header fields that are specific to the proxy that a cache uses when forwarding a request MUST NOT be stored, unless the cache incorporates the identity of the proxy into the cache key." | MUST | covered | For a 304: Proxy-Authenticate and Proxy-Authentication-Info in `a_304_replaces_fields_but_not_those_of_the_body_or_the_hop` |
| "the cache MUST add each header field in the provided response to the stored response, replacing field values that are already present", with exceptions | MUST | covered | `a_304_replaces_fields_but_not_those_of_the_body_or_the_hop` (one line in place of two, two new ones). Merging twice is merging once: *any exchange* |
| Exception: "The Content-Length header field" | MUST | covered | `a_304_replaces_fields_but_not_those_of_the_body_or_the_hop`; *any exchange* |
| "Implementations MAY automatically omit such header fields from updates" (Content-Range); Content-Encoding may be omitted when the stored content depends on it | MAY | covered | Both are omitted: `a_304_replaces_fields_but_not_those_of_the_body_or_the_hop`; *any exchange* |
| §3.1 "Caches MUST include all received response header fields -- including unrecognized ones -- when storing a response" | MUST | covered | All but the fields for one hop. `X-Accel-Expires` is stored and taken out of each answer, since it is meant for this cache alone: `e2e::an_expired_response_is_revalidated_and_served_with_the_new_head` (fields nobody knows), `e2e::the_origins_word_to_the_cache_stays_there` |
| §3.1 "Caches MUST NOT combine trailer fields with header fields." | MUST | covered | Trailers are not stored. No test |

### §3.3 Incomplete responses

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "a cache MUST NOT store incomplete or partial-content responses if it does not support the Range and Content-Range header fields" | MUST | covered | Neither a 206 is stored nor a body that ends where the connection does, since its truncation cannot be seen: `responses_that_are_not_stored`. Without `cache.slice`, the answer to a request with Range is not stored: `requests_by_what_the_cache_does_with_them`. Nor is a body that the origin cut short: `e2e::a_body_that_the_origin_cut_short_or_ends_by_closing_is_not_stored` |

### §3.5 Authenticated requests

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "A shared cache MUST NOT use a cached response to a request with an Authorization header field (Section 11.6.2 of [HTTP]) to satisfy any subsequent request unless the response contains a Cache-Control field with a response directive (Section 5.2.2) that allows it to be stored by a shared cache" | MUST | covered | Such a response is not stored: `responses_to_requests_with_authorization` |
| "must-revalidate (Section 5.2.2.2), public (Section 5.2.2.9), and s-maxage (Section 5.2.2.10)" have such an effect | definition | covered | `responses_to_requests_with_authorization`. Only when well formed: `public=yes` and `s-maxage=x` allow nothing. None of them allows it when the lifetime is the config's |

`ttl` is stricter than the RFC, which has nothing on cookies: a response stored because of `ttl` is
neither stored for nor used for a request with a Cookie of the client's own. The RFC leaves it to
the origin to say `private`, but an origin that says nothing has not been asked. A lifetime from the
origin covers such requests, as in the RFC: `responses_to_requests_with_a_cookie`; *any exchange*;
`e2e::ttl_does_not_cover_requests_with_a_cookie`,
`e2e::a_lifetime_of_the_origins_covers_requests_with_a_cookie`. One whose lifetime is over when it
comes covers none: `e2e_cache::what_arrives_stale_is_no_page_for_everyone`. A response to be
validated at each use covers them only with an ETag. With a date alone, a 304 to one user's cookie
says that this user's page has not changed since, not that the stored one is theirs:
`e2e::a_response_to_be_validated_by_its_date_is_for_one_user`.

### §4, §4.1 Reuse and Vary

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "the presented target URI (Section 7.1 of [HTTP]) and that of the stored response match" | MUST | covered | Scheme, host with port, path and query, byte for byte: `e2e::hosts_with_other_ports_are_other_urls`, `e2e::a_response_over_https_is_not_one_over_http`. More than the URI must match, since the config can send the origin different requests for one URI: `e2e::steps_that_send_other_requests_for_one_url_share_nothing`, `e2e::what_request_headers_set_keeps_answers_apart`. So must the fields that tell an origin which URL a proxy in front saw: `e2e::fields_that_origins_build_urls_from_keep_answers_apart` |
| "the request method associated with the stored response allows it to be used for the presented request" | MUST | covered | A stored answer to a GET answers GET and HEAD: `e2e::a_stored_200_answers_conditions_and_ranges` |
| "When a stored response is used to satisfy a request without validation, a cache MUST generate an Age header field (Section 5.1), replacing any present in the response with a value equal to the stored response's current_age" | MUST | covered | `e2e::a_stored_200_answers_conditions_and_ranges`, `e2e::a_response_without_dates_is_dated_when_it_comes` |
| "A cache MUST write through requests with methods that are unsafe (Section 9.2.1 of [HTTP]) to the origin server" | MUST | covered | `e2e::a_change_through_any_step_of_the_site_removes_what_is_stored` |
| "if the cache cannot use the returned response for some or all of the collapsed requests, it will need to forward the requests in order to satisfy them" | definition | covered | At once when the head says so, and after 5 seconds whatever happens: `e2e::requests_for_what_cannot_be_stored_do_not_wait_for_each_other`, `e2e::a_request_with_authorization_joins_only_what_it_may_read`, `e2e::an_origin_that_stalls_in_a_body_holds_up_no_one_else_for_long`. Requests for a response to be validated at each use are not collapsed: `e2e::responses_validated_on_every_use_are_validated_side_by_side` |
| "When more than one suitable response is stored, a cache MUST use the most recent one (as determined by the Date header field)." | MUST | deviation | The one stored last is used. The Date order differs only when origins disagree on the time. No test |
| "the stored response does not contain the no-cache directive (Section 5.2.2.4), unless it is successfully validated" | MUST | covered | `freshness_lifetimes`, `stale_responses_and_what_allows_them`; *any exchange* |
| "the cache MUST NOT use that stored response without revalidation unless all the presented request header fields nominated by that Vary field value match those fields in the original request" | MUST | covered | `requests_a_stored_response_answers`; *any exchange* (a request matches exactly when it would have stored the same values) |
| Matching allows "adding or removing whitespace, where allowed in the header field's syntax", "combining multiple header field lines with the same field name" and "normalizing both header field values in a way that is known to have identical semantics" | definition | covered | Lines are combined for every field. Whitespace is dropped in Accept, Accept-Charset and Accept-Language, case in the last two, and Accept-Encoding is reduced to what it says of the codings the proxy knows: `requests_a_stored_response_answers`, `accept_encoding_is_reduced_to_what_it_means` |
| "If (after any normalization that might take place) a header field is absent from a request, it can only match another request if it is also absent there." | definition | covered | `requests_a_stored_response_answers` (absent and empty, for an unknown field and for Accept-Encoding) |
| A field that an origin can read as one its Vary names (`X_Lang` for `X-Lang`) | defense | covered | Compared too, with the name it has, so no client can store a page that others get, whether the origin reads the field or ignores it. Other spellings of Accept-Encoding do not reach the origin of a cached step: `e2e_cache::a_response_varies_on_every_spelling_of_the_field_it_names`, `e2e_cache::a_spelling_that_the_origin_ignores_does_not_stand_for_the_field` |
| A response with a Content-Encoding and no `Vary: Accept-Encoding` matches any request | definition | deviation | It is matched as if it named Accept-Encoding, since a client that does not know the coding could not read it. The client gets the fields as the origin wrote them: `e2e::an_encoded_response_varies_on_accept_encoding_unsaid`; *any exchange* |
| "A stored response with a Vary header field value containing a member \"*\" always fails to match." | definition | covered | Not stored, nor is one whose Vary has a member that is no field name: `responses_that_are_not_stored` |

### §4.2 Freshness

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "response_is_fresh = (freshness_lifetime > current_age)" | definition | covered | `stale_responses_and_what_allows_them` |
| "a cache recipient SHOULD match the field value case-insensitively" (dates) | SHOULD | covered | `freshness_lifetimes`; *any exchange* |
| "A cache recipient MUST NOT allow local time zones to influence the calculation or comparison of an age or expiration time." | MUST | n/a | Times are unix seconds, and no function reads a zone |
| "A cache recipient SHOULD consider a date with a zone abbreviation other than \"GMT\" to be invalid for calculating expiration." | SHOULD | covered | `freshness_lifetimes` |
| §4.2.1 the first match of `s-maxage`, `max-age`, Expires less Date, using "the time the message was received if it is not present" | definition | covered | `freshness_lifetimes`. `X-Accel-Expires` comes before them, and does not lift `no-cache` |
| §4.2.1 "either the first occurrence should be used or the response should be considered stale" (more than one value) | SHOULD | covered | Stale when they differ, and one value when they are the same: `freshness_lifetimes` |
| §4.2.1 "If directives conflict (e.g., both max-age and no-cache are present), the most restrictive directive should be honored." | SHOULD | covered | `freshness_lifetimes`, `responses_that_are_not_stored` (`public` with `private`) |
| §4.2.1 "Caches are encouraged to consider responses that have invalid freshness information (e.g., a max-age directive with non-integer content) to be stale." | SHOULD | covered | Stale, and never served without validation. So is a response whose Cache-Control does not parse: `freshness_lifetimes` |
| §4.2.2 "A cache MUST NOT use heuristics to determine freshness when an explicit expiration time is present in the stored response." | MUST | covered | The configured lifetime is the only one that is not the origin's: `the_configured_lifetime_is_for_responses_that_state_none` |
| §4.2.2 heuristics are for "heuristically cacheable" statuses and responses "marked as explicitly cacheable" | MUST | covered | `the_configured_lifetime_is_for_responses_that_state_none` |
| §4.2.3 "A cache MUST interpret this value relative to the time the request was initiated, not the time that the response was received." (Age) | MUST | covered | `ages_on_arrival_and_after` |
| §4.2.3 corrected_initial_age and current_age | definition | covered | The larger of apparent_age and corrected_age_value: `ages_on_arrival_and_after`. It never falls as the clock advances: *any exchange* |
| §4.2.4 "A cache MUST NOT generate a stale response if it is prohibited by an explicit in-protocol directive" | MUST | covered | `no-cache`, `must-revalidate` and `proxy-revalidate`, whatever RFC 5861 or the config allows, and `s-maxage`, whatever the config allows: `stale_responses_and_what_allows_them`; *any exchange* |
| §4.2.4 "A cache MUST NOT generate a stale response unless it is disconnected or doing so is explicitly permitted by the client or origin server" or by configuration | MUST | covered | Never without a window from the response or the config: `stale_responses_and_what_allows_them` |

### §4.3 Validation

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §4.3.1 "MUST send the relevant entity tags (using If-Match, If-None-Match, or If-Range) if the entity tags were provided in the stored response(s) being validated" | MUST | covered | `e2e::an_expired_response_is_revalidated_and_served_with_the_new_head` |
| §4.3.1 "SHOULD send the Last-Modified value (using If-Modified-Since) if the request is not for a subrange, a single stored response is being validated, and that response contains a Last-Modified value" | SHOULD | covered | `e2e::an_expired_response_is_revalidated_and_served_with_the_new_head` |
| §4.3.2 "If a cache receives a request that can be satisfied by reusing a stored 200 (OK) or 206 (Partial Content) response, as per Section 4, the cache SHOULD evaluate any applicable conditional header field preconditions" | SHOULD | covered | `e2e::a_stored_200_answers_conditions_and_ranges`, `e2e::conditions_ranges_and_heads_over_http2_and_http3`. On a miss the origin is asked for the whole response and the client's conditions are evaluated against it: `e2e::a_miss_asks_for_the_whole_response_whatever_the_clients_conditions` |
| §4.3.2 If-Modified-Since without a stored Last-Modified: "a cache SHOULD use the stored response's Date field value (or, if no Date field is present, the time that the stored response was received)" | SHOULD | covered | `e2e::a_response_without_dates_is_dated_when_it_comes` |
| §4.3.2 "A cache that implements partial responses to range requests" "also needs to evaluate a received If-Range header field" | definition | covered | `e2e::a_stored_200_answers_conditions_and_ranges` |
| §4.3.2 a 304 with a tag "that is not in the client's list": "the cache MUST generate a 200 (OK) response for the client by reusing its corresponding stored response" | MUST | covered | The client's tags are not sent with the cache's, and are compared with the updated response: `e2e::an_expired_response_is_revalidated_and_served_with_the_new_head` |
| §4.3.3 "the cache MUST use the full response to satisfy the request" | MUST | covered | `e2e::a_changed_page_replaces_the_expired_one` |
| §4.3.3 a 5xx while validating: "it can either forward this response to the requesting client or act as if the server failed to respond" | MAY | covered | A stale response that `stale-if-error` allows stands in for a 500, 502, 503 or 504, and for no answer: `e2e::a_stale_response_stands_in_for_an_origin_that_fails` |
| §4.3.5 "When a cache makes an inbound HEAD request for a target URI and receives a 200 (OK) response, the cache SHOULD update or invalidate each of its stored GET responses that could have been chosen for that request" | SHOULD | deviation | A HEAD that no fresh response answers is forwarded and changes nothing. The next GET validates what is stored. No test |
| §4.3.2 "the If-Match and If-Unmodified-Since conditional header fields are not applicable to a cache" | definition | covered | A request with either is not handled: `requests_by_what_the_cache_does_with_them` |
| §4.3.4 "If the new response contains one or more \"strong validators\"": "If none of the initial set contains at least one of the same strong validators, then the cache MUST NOT use the new response to update any stored responses." | MUST | deviation | Tags are compared weakly. The request named this response's validators and no others, so the origin has already compared its tag with them. An origin that compresses its 200s sends a weak tag on those and the strong one on the 304. The stored tag stays: `which_304_updates_a_stored_response` |
| §4.3.4 "one or more \"weak validators\"", when they "correspond to one of the initial set's stored responses" | definition | covered | A weak tag by weak comparison; Last-Modified by date, when the 304 has no tag: `which_304_updates_a_stored_response` |
| §4.3.4 a 304 that "does not include any form of validator" updates a stored response that "also lacks a validator" | definition | deviation | It updates the response whose validators the request named, also when the origin left them out of the 304: `which_304_updates_a_stored_response` |
| §4.3.4 "the cache MUST update its header fields with the header fields provided in the 304 (Not Modified) response" | MUST | covered | `a_304_replaces_fields_but_not_those_of_the_body_or_the_hop`. The result is judged like any response, so a 304 can forbid storing it: `a_304_may_bring_what_forbids_to_store` |

A 304 stands for a 200 (RFC 9110 §15.4.5), so the rules find validators only in a stored 200 or
203: `validators_of_a_stored_response`.

### §4.4 Invalidation

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "A cache MUST invalidate the target URI (Section 7.1 of [HTTP]) when it receives a non-error status code in response to an unsafe request method (including methods whose safety is unknown)." | MUST | deviation | The URL is the one the origin gets, not the one the client asked for. An unsafe request through a step that rewrites the path or sends another Host leaves what is stored for the client's URL, unless the step that stored it does the same (config.md, "Response cache"). Every response stored for the origin's URL is removed, whichever `proxy` step of whichever site the request went through and however it wrote the host: `e2e::a_change_through_any_step_of_the_site_removes_what_is_stored`, `e2e_cache::a_change_through_any_site_and_any_name_of_the_host_removes_what_is_stored`. So is what another request is fetching for it at that moment: `e2e::a_change_while_a_miss_is_filled_leaves_nothing_stored`, `e2e::a_change_while_a_revalidation_runs_leaves_nothing_stored`. A request that an origin got and did not answer counts too: `e2e::a_change_that_is_not_answered_removes_what_is_stored`. One that a reload with another `cache.size` overtakes also removes it from the new store: `e2e::what_a_request_changes_is_dropped_from_a_store_made_meanwhile` |
| "A cache MAY invalidate other URIs when it receives a non-error status code in response to an unsafe request method" | MAY | n/a | Location and Content-Location are not read |

### §5.1 Age

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "a cache encountering a message with a list-based Age field value SHOULD use the first member of the field value, discarding subsequent ones" | SHOULD | covered | `ages_on_arrival_and_after` |
| "If the field value (after discarding additional members, as per above) is invalid (e.g., it contains something other than a non-negative integer), a cache SHOULD ignore the field." | SHOULD | covered | `ages_on_arrival_and_after` |

### §5.2 Cache-Control

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "Cache directives are identified by a token, to be compared case-insensitively" | definition | covered | `freshness_lifetimes`; *any exchange* |
| "For the directives defined below that define arguments, recipients ought to accept both forms" (token and quoted-string) | SHOULD | covered | `freshness_lifetimes` |
| §5.2.1 request directives "are advisory; caches MAY implement them, but are not required to" | MAY | covered | `no-cache` and `max-age` change nothing: `requests_by_what_the_cache_does_with_them`. Of them all, only `no-store` is read |
| §5.2.1.5 `no-store` in a request: "a cache MUST NOT store any part of either this request or any response to it" | MUST | covered | `requests_by_what_the_cache_does_with_them`, `responses_that_are_not_stored`; *any exchange* |
| §5.2.2.2 `must-revalidate`: "once the response has become stale, a cache MUST NOT reuse that response to satisfy another request until it has been successfully validated by the origin" | MUST | covered | `stale_responses_and_what_allows_them`; *any exchange* |
| §5.2.2.3 `must-understand`: "the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements" | SHOULD | deviation | `no-store` always forbids storing: `responses_that_are_not_stored`. The directive is not implemented, and not storing is safe |
| §5.2.2.4 `no-cache`: "the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response" | MUST | covered | With field names too, as the note there allows: `freshness_lifetimes`. Not stored without a validator: `responses_that_are_not_stored` |
| §5.2.2.5 `no-store`: "a cache MUST NOT store any part of either the immediate request or the response" | MUST | covered | `responses_that_are_not_stored`; *any exchange* |
| §5.2.2.7 `private`: "a shared cache MUST NOT store the response" | MUST | covered | With field names too: `responses_that_are_not_stored`; *any exchange* |
| §5.2.2.8 `proxy-revalidate`: "a shared cache MUST NOT reuse that response to satisfy another request until it has been successfully validated by the origin" | MUST | covered | `stale_responses_and_what_allows_them`; *any exchange* |
| §5.2.2.10 `s-maxage`: "A shared cache MUST NOT reuse a stale response with s-maxage to satisfy another request until it has been successfully validated by the origin" | MUST | deviation | Unless `stale-while-revalidate` or `stale-if-error` stands beside it, since an origin that sends both, as Next.js does, asks for both. A window from the config does not count: `stale_responses_and_what_allows_them` |
| §5.2.3 "A cache MUST ignore unrecognized cache directives." | MUST | covered | With their quoted arguments, whatever these hold: `freshness_lifetimes` |

## RFC 5861

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §3 "caches MAY serve the response in which it appears after it becomes stale, up to the indicated number of seconds" | MAY | covered | `stale_responses_and_what_allows_them`; at once, while one request asks the origin: `e2e::a_stale_response_is_served_while_one_request_revalidates_it` |
| §3 "If delta-seconds passes without the cached entity being revalidated, it SHOULD NOT continue to be served stale, absent other information." | SHOULD | covered | `stale_responses_and_what_allows_them` |
| §4 "when the cached response is more stale than the indicated amount, the cached response SHOULD NOT be used to satisfy the request, absent other information" | SHOULD | covered | `stale_responses_and_what_allows_them` |
| §4 "When used as a request Cache-Control extension, its scope of application is the request it appears in" | MAY | deviation | Ignored in a request, like the other advisory directives, since a client does not decide what a shared cache serves stale. No test |

## RFC 9211

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §2 "Each List member identifies the cache that inserted it, and this identifier MUST be a String or Token." | MUST | covered | The token `upstreamer`: `cache_status_members` |
| §2.1 "\"hit\" and \"fwd\" are exclusive; only one of them should appear on each list member." | SHOULD | covered | One type or the other: `cache_status_members` |
| §2.2 `fwd` is one of the reasons defined there | definition | covered | `bypass`, `method`, `uri-miss`, `vary-miss`, `stale`: `cache_status_members`, `e2e::every_way_of_answering_is_told_to_the_client_the_log_and_the_metrics`. `miss` is for caches that cannot tell the two misses apart, and nothing partial is stored |
| §2.3 `fwd-status` is an Integer, §2.4 `ttl` an Integer that "may be negative, to indicate staleness", §2.5 `stored` and §2.6 `collapsed` Booleans | definition | covered | `cache_status_members`; `ttl` for any response and clock: *any exchange* |
