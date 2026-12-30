# Files conformance: the origin server

Every requirement of RFC 9110 that binds the `files` step, which is the origin server for the
paths it answers: conditional requests (§13), validators (§8.8, with the date formats of
§5.6.7), ranges (§14 and the 206, 304 and 416 status codes), content negotiation of
precompressed sidecars (§12.5.3, §12.5.5), methods (§9.1, §9.3.2, §15.5.6), content types
(§8.3), and the mapping of a request path to a file (§17.3). Framing of these responses
(Content-Length on HEAD and 304, chunking) is in [http1.md](http1.md). How `files` meets
`encode` is in [interactions.md](interactions.md).

## Reading the table

- **Level** is the requirement's keyword: MUST (MUST NOT included), SHOULD (SHOULD NOT), MAY.
  *definition* marks a rule the RFC states without a keyword (how a condition evaluates,
  what makes a range satisfiable), kept because a server that got it wrong would answer
  differently from its peers. *design* marks a choice no RFC makes, recorded because a
  client or a cache sees it.
- **Status**: *covered* means a test holds the behavior today; *fixed* means a pull request
  changes the behavior to conform and adds the test that fails without it; *deviation* means
  the file server deliberately does otherwise, for the reason given; *n/a* means the
  requirement does not bind it, for the reason given. For a MAY, the row records which way
  the server goes and the test that keeps it there.
- **Evidence** names the test that fails if the behavior breaks. Unqualified names are tests
  of `tests/conformance_files.rs`, which drive the real binary over a socket with a tree of
  files, sidecars and mtimes made for each test. `e2e_sites::…`, `e2e_proxy::…` and
  `interactions::…` (`tests/conformance_interactions.rs`) drive the binary too.
  `negotiate::…` and `encode::…` are unit tests of `src/files/negotiate.rs` and
  `src/encode.rs`.

The file server evaluates preconditions and ranges against the representation a request
selects: the identity bytes, or a precompressed sidecar (`<file>.br`, `.zst`, `.gz`) when
Accept-Encoding asks for one. A GET whose Range is honored (206 or 416) selects the identity
bytes. Each representation has its own ETag. Preconditions apply to GET and HEAD of a file
that exists, ranges to GET, and neither inside an error route.

## §13 Conditional requests

### §13.1.1 If-Match

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "When an origin server receives a request that selects a representation and that request includes an If-Match header field, the origin server MUST evaluate the If-Match condition per Section 13.2 prior to performing the method." | MUST | fixed | If-Match was ignored. [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_match_sends_the_file_only_for_a_current_strong_tag` |
| To evaluate: `*` is true when a current representation exists; a list is true when any listed tag matches; otherwise false | definition | fixed | [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_match_sends_the_file_only_for_a_current_strong_tag` (`*`, a list, a list over two field lines, an unquoted tag) |
| "An origin server MUST use the strong comparison function when comparing entity tags for If-Match" | MUST | fixed | `W/"<tag>"` fails. [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_match_sends_the_file_only_for_a_current_strong_tag` |
| "An origin server that evaluates an If-Match condition MUST NOT perform the requested method if the condition evaluates to false. Instead, the origin server MAY indicate that the conditional request failed by responding with a 412" | MUST, MAY | fixed | 412, through the site's error routes like a 404. [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_match_sends_the_file_only_for_a_current_strong_tag` (GET, HEAD, and a range) |
| The tag compared is the one of the representation sent (§13.1.1 "the entity tag of the selected representation") | definition | fixed | A sidecar is compared by its own tag; an answer to If-Match is never compressed on the fly, so the representation compared is the one sent. [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_match_compares_with_the_tag_of_the_representation_sent`, `encode::eligibility_matrix` |

### §13.1.2 If-None-Match

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "A recipient MUST use the weak comparison function when comparing entity tags for If-None-Match" | MUST | covered | `if_none_match_compares_weakly_and_answers_get_and_head_with_304` (`W/"<tag>"` matches) |
| "the origin server MUST evaluate the If-None-Match condition per Section 13.2 prior to performing the method"; `*` is false when a current representation exists, a list is false when a listed tag matches | MUST | covered (one line), fixed (several lines) | `if_none_match_compares_weakly_and_answers_get_and_head_with_304` (`*`, a list, garbage). A match on a second field line was not read (RFC 9110 §5.3: the lines are one list): [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `a_precondition_sent_on_several_lines_is_one_field` |
| "An origin server ... MUST NOT perform the requested method if the condition evaluates to false; instead, the origin server MUST respond with either a) the 304 (Not Modified) status code if the request method is GET or HEAD or b) the 412 ... for all other request methods." | MUST | covered | GET and HEAD get 304: `if_none_match_compares_weakly_and_answers_get_and_head_with_304`. Other methods are refused before preconditions (§13.2.1) |
| A tag names one representation: the identity tag does not revalidate a sidecar, nor the reverse | definition | covered | `each_representation_has_a_strong_tag_of_its_own`; on-the-fly compression: `e2e_sites::a_304_names_the_compressed_representation_it_revalidates` |

### §13.1.3 If-Modified-Since

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "A recipient MUST ignore If-Modified-Since if the request contains an If-None-Match header field" | MUST | covered | `if_modified_since_answers_304_unless_the_file_changed_after_it` |
| "A recipient MUST ignore the If-Modified-Since header field if the received field value is not a valid HTTP-date, the field value has more than one member, or if the request method is neither GET nor HEAD." | MUST | covered (one line), fixed (several lines) | `if_modified_since_answers_304_unless_the_file_changed_after_it` (`yesterday`, a lower-case date, two dates on one line). Two field lines were read as their first: [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `a_precondition_sent_on_several_lines_is_one_field`. Other methods never reach preconditions |
| "A recipient MUST ignore the If-Modified-Since header field if the resource does not have a modification date available." | MUST | covered | A file with mtime 1 (every Nix store path) has none: `a_file_without_a_modification_date_has_no_last_modified_and_ignores_dates` |
| "A recipient MUST interpret an If-Modified-Since field value's timestamp in terms of the origin server's clock." | MUST | covered | Compared with the file's mtime as the server reads it: `if_modified_since_answers_304_unless_the_file_changed_after_it` |
| "the origin server SHOULD evaluate the If-Modified-Since condition"; when false it "SHOULD NOT perform the requested method", "SHOULD generate a 304" | SHOULD | covered | `if_modified_since_answers_304_unless_the_file_changed_after_it` (equal and later dates 304, a second earlier 200, GET and HEAD) |

### §13.1.4 If-Unmodified-Since

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "the origin server MUST evaluate the If-Unmodified-Since condition per Section 13.2 prior to performing the method"; if false it "MUST NOT perform the requested method" and "MAY ... 412" | MUST, MAY | fixed | If-Unmodified-Since was ignored. [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_unmodified_since_sends_the_file_only_if_unchanged_since` |
| "A recipient MUST ignore If-Unmodified-Since if the request contains an If-Match header field" | MUST | fixed | [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_unmodified_since_sends_the_file_only_if_unchanged_since` |
| "A recipient MUST ignore the If-Unmodified-Since header field if the received field value is not a valid HTTP-date (including when the field value appears to be a list of dates)." | MUST | fixed | One line with two dates, two lines, `yesterday`: [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_unmodified_since_sends_the_file_only_if_unchanged_since` |
| "A recipient MUST ignore the If-Unmodified-Since header field if the resource does not have a modification date available." | MUST | fixed | [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_unmodified_since_sends_the_file_only_if_unchanged_since` (the mtime-1 file) |
| "A recipient MUST interpret an If-Unmodified-Since field value's timestamp in terms of the origin server's clock." | MUST | fixed | [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `if_unmodified_since_sends_the_file_only_if_unchanged_since` |

### §13.1.5 If-Range

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "A server MUST ignore an If-Range header field received in a request that does not contain a Range header field." | MUST | covered | `if_range_sends_the_range_only_for_the_current_strong_tag` |
| "An origin server MUST ignore an If-Range header field received in a request for a target resource that does not support Range requests." | MUST | n/a | Every file supports ranges. An error page ignores Range, and If-Range with it: `preconditions_and_ranges_are_ignored_where_the_answer_is_no_2xx` |
| "A server that receives an If-Range header field on a Range request MUST evaluate the condition per Section 13.2 prior to performing the method." | MUST | covered | `if_range_sends_the_range_only_for_the_current_strong_tag` |
| An entity-tag is true when it "exactly matches the ETag field value for the selected representation using the strong comparison function" | definition | covered | `W/"<tag>"` and another tag send the whole file: `if_range_sends_the_range_only_for_the_current_strong_tag`. A sidecar's tag never names the identity bytes a range comes from: `a_range_is_served_from_the_identity_representation` |
| An HTTP-date: "If the HTTP-date validator provided is not a strong validator in the sense defined by Section 8.8.2.2, the condition is false." | definition | covered | The file server never takes a date as strong: an mtime has one-second resolution in the date and a file can change twice in a second (§8.8.2.2). Every file has a strong ETag to use instead. `if_range_sends_the_range_only_for_the_current_strong_tag` (the exact Last-Modified sends the whole file) |
| "A recipient of an If-Range header field MUST ignore the Range header field if the If-Range condition evaluates to false. Otherwise, the recipient SHOULD process the Range header field as requested." | MUST, SHOULD | covered | `if_range_sends_the_range_only_for_the_current_strong_tag` |

### §13.2 Evaluation

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §13.2.1 "a recipient cache or origin server MUST evaluate received request preconditions after it has successfully performed its normal request checks and just before it would ... perform the action associated with the request method" | MUST | covered | A missing file is 404 and a refused method 405 whatever the preconditions: `preconditions_and_ranges_are_ignored_where_the_answer_is_no_2xx` |
| §13.2.1 "A server MUST ignore all received preconditions if its response to the same request without those conditions ... would have been a status code other than a 2xx (Successful) or 412" | MUST | covered | An error page served by `files` keeps its status with `If-None-Match: *`, a future If-Modified-Since or a Range: `preconditions_and_ranges_are_ignored_where_the_answer_is_no_2xx` |
| §13.2.1 "a server MUST ignore the conditional request header fields ... when received with a request method that does not involve the selection or modification of a selected representation, such as CONNECT, OPTIONS, or TRACE" | MUST | covered | OPTIONS is 405 whatever the preconditions: `preconditions_and_ranges_are_ignored_where_the_answer_is_no_2xx`. CONNECT never reaches a route ([http1.md](http1.md)) |
| §13.2.2 "A recipient cache or origin server MUST evaluate the request preconditions defined by this specification in the following order": If-Match, else If-Unmodified-Since (412); If-None-Match, else If-Modified-Since (304); then If-Range | MUST | fixed | Steps 1 and 2 were missing. [#53](https://github.com/GustavoWidman/upstreamer/pull/53), `preconditions_are_evaluated_in_the_order_of_rfc_9110`. Steps 3 and 4: `if_modified_since_answers_304_unless_the_file_changed_after_it`. Step 5 last: `a_range_is_ignored_when_preconditions_answer_304` |

## §8.8 Validators and §5.6.7 dates

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §8.8.3 "An origin server SHOULD send an ETag for any selected representation for which detection of changes can be reasonably and consistently determined" | SHOULD | covered | Every 200, 206 and 304 from a file carries one: `each_representation_has_a_strong_tag_of_its_own`, `single_byte_ranges_in_every_form`, `a_304_carries_the_fields_its_200_would_and_no_other_metadata` |
| §8.8.1 "a validator is weak if it is shared by two or more representations of a given resource at the same time, unless those representations have identical representation data" | definition | covered | The identity bytes and each sidecar have tags of their own (the ETag sidecar beside each file, else one derived from that file): `each_representation_has_a_strong_tag_of_its_own`. On-the-fly compression suffixes the coding: `encode::each_coding_gets_its_own_strong_etag`, `e2e_sites::a_304_names_the_compressed_representation_it_revalidates` |
| §8.8.3 "If an origin server provides an entity tag for a representation and the generation of that entity tag does not satisfy all of the characteristics of a strong validator (Section 8.8.1), then the origin server MUST mark the entity tag as weak" | MUST | covered (store, sidecar), deviation (mtime, compression) | A Nix store path never changes its bytes, so its tag (path and size) is strong; an ETag sidecar is the operator's tag. A file elsewhere is tagged by its mtime to the nanosecond and its size, sent strong as nginx and Caddy send theirs: a rewrite that keeps the size inside one tick of the file system's clock keeps the tag, and a weak tag would cost every client If-Range and If-Match. A representation compressed on the fly is `"<tag>-<coding>"`: within one build the same bytes compress to the same bytes, and a build whose compressor changes can give other bytes under one tag. No range is taken from a compressed representation and If-Match never matches one ([#53](https://github.com/GustavoWidman/upstreamer/pull/53)), so no client can splice them |
| §8.8.2.1 "An origin server SHOULD send Last-Modified for any selected representation for which a last modification date can be reasonably and consistently determined" | SHOULD | covered | A file's mtime: `if_modified_since_answers_304_unless_the_file_changed_after_it`. None for mtime 1, the date of every store path, which says nothing of when its bytes were made: `a_file_without_a_modification_date_has_no_last_modified_and_ignores_dates` |
| §8.8.2.1 "An origin server SHOULD obtain the Last-Modified value of the representation as close as possible to the time that it generates the Date field value for its response." | SHOULD | covered | Files outside the store are looked at again after a second: `a_changed_file_is_answered_with_its_new_validators` |
| §8.8.2.1 "An origin server with a clock ... MUST NOT generate a Last-Modified date that is later than the server's time of message origination (Date)"; a time "in the future ... MUST [be replaced] with the message origination date" | MUST | fixed | A future mtime was sent as it was. [#68](https://github.com/GustavoWidman/upstreamer/pull/68), `a_file_dated_in_the_future_is_last_modified_when_it_is_sent` |
| §8.8.2.1 "An origin server without a clock MUST NOT generate a Last-Modified date" | MUST | n/a | Every core keeps a clock |
| §5.6.7 "A recipient that parses a timestamp value in an HTTP field MUST accept all three HTTP-date formats." | MUST | fixed | Only IMF-fixdate was read. [#67](https://github.com/GustavoWidman/upstreamer/pull/67), `if_modified_since_reads_every_http_date_format` |
| §5.6.7 "Recipients of a timestamp value in rfc850-date format ... MUST interpret a timestamp that appears to be more than 50 years in the future as representing the most recent year in the past that had the same last two digits." | MUST | fixed | [#67](https://github.com/GustavoWidman/upstreamer/pull/67), `if_modified_since_reads_every_http_date_format` (`94` is 1994, `37` is 2037), `negotiate::two_digit_years_are_at_most_50_years_ahead` |
| §5.6.7 "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format." | MUST | covered | `if_modified_since_answers_304_unless_the_file_changed_after_it` (`Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT`) |
| §5.6.7 "HTTP-date is case sensitive." | definition | covered | A lower-case date is no date: `if_modified_since_answers_304_unless_the_file_changed_after_it` |

## §14 Ranges, §15.3.7 206, §15.5.17 416

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §14.2 "A server MAY ignore the Range header field." | MAY | covered | One range of a file is served: `single_byte_ranges_in_every_form` (`a-b`, `a-`, `-n`, a suffix longer than the file, a last position past the end, a trailing empty element, the unit in any case) |
| §14.2 "A server MUST ignore a Range header field received with a request method that is unrecognized or for which range handling is not defined." | MUST | covered | HEAD gets 200 and the whole length: `ranges_the_file_server_does_not_serve_get_the_whole_file` |
| §14.2 "An origin server MUST ignore a Range header field that contains a range unit it does not understand." | MUST | covered | `items=0-3`: `ranges_the_file_server_does_not_serve_get_the_whole_file` |
| §14.2 "A server that supports range requests MAY ignore or reject a Range header field that contains an invalid ranges-specifier ..., a ranges-specifier with more than two overlapping ranges, or a set of many small ranges" | MAY | covered | Ignored: `bytes=5-2`, `bytes=abc`, `bytes=`, `bytes 0-3` get the whole file: `ranges_the_file_server_does_not_serve_get_the_whole_file` |
| §14.1.2, §15.3.7.2 several ranges: "If multiple parts are being transferred, the server generating the 206 response MUST generate "multipart/byteranges" content" | MUST | n/a | No 206 holds more than one part: a request for several ranges gets the whole file with 200 (§14.2 MAY ignore). `ranges_the_file_server_does_not_serve_get_the_whole_file` (`bytes=0-1,4-5`, `bytes=0-1, -2`) |
| §14.1.1 "recipients MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows" | MUST | covered | A position past 2^64 is the end of the file as a last position or suffix, and unsatisfiable as a first: `single_byte_ranges_in_every_form`, `unsatisfiable_ranges_get_416_with_the_current_length` |
| §14.1.1 a range-spec is satisfiable if it is "an int-range with a first-pos that is less than the current length" or "a suffix-range with a non-zero suffix-length" | definition | covered | `single_byte_ranges_in_every_form`, `unsatisfiable_ranges_get_416_with_the_current_length` (`bytes=36-` of 36 bytes, `bytes=-0`) |
| §14.1.1 "When a selected representation has zero length, the only satisfiable form of range-spec in a GET request is a suffix-range with a non-zero suffix-length"; §14.2 "A server that supports range requests MAY ignore a Range header field when the selected representation has no content" | definition, MAY | fixed | `bytes=-5` of an empty file got 416, which says it is unsatisfiable. No 206 can hold an empty range, so the Range is ignored and the file sent with 200. `bytes=0-` stays 416. [#69](https://github.com/GustavoWidman/upstreamer/pull/69), `a_suffix_range_of_an_empty_file_gets_the_empty_file` |
| §14.2 "The Range header field is evaluated after evaluating the precondition header fields ... Range is ignored when a conditional GET would result in a 304" | definition | covered | `a_range_is_ignored_when_preconditions_answer_304`; after a 412: `preconditions_are_evaluated_in_the_order_of_rfc_9110` ([#53](https://github.com/GustavoWidman/upstreamer/pull/53)) |
| §14.2 a satisfiable range: "the server SHOULD send a 206 (Partial Content) response"; an unsatisfiable one: "the server SHOULD send a 416" | SHOULD | covered | `single_byte_ranges_in_every_form`, `unsatisfiable_ranges_get_416_with_the_current_length` |
| §14.4 "For byte ranges, a sender SHOULD indicate the complete length of the representation from which the range has been extracted" | SHOULD | covered | `bytes 0-3/36`: `single_byte_ranges_in_every_form` |
| §14.4, §15.5.17 "A server generating a 416 (Range Not Satisfiable) response to a byte-range request SHOULD send a Content-Range header field with an unsatisfied-range value" | SHOULD | covered | `bytes */36`: `unsatisfiable_ranges_get_416_with_the_current_length` |
| §14.4 "only the 206 (Partial Content) and 416 (Range Not Satisfiable) status codes describe a meaning for Content-Range" | definition | covered | No Content-Range on a 200 or a 304: `ranges_the_file_server_does_not_serve_get_the_whole_file`, `a_range_is_ignored_when_preconditions_answer_304` |
| §14.3 "A server that does not support any kind of range request for the target resource MAY send Accept-Ranges: none"; one that does MAY send `bytes` | MAY | covered | `Accept-Ranges: bytes` on every 200 and 206 from a file, a sidecar's included: `a_range_is_served_from_the_identity_representation`, `single_byte_ranges_in_every_form`. Removed when compressing on the fly: `encode::wrap_edits_the_head_for_the_encoded_representation` |
| Ranges of a compressed representation | design | covered | A range is taken from the identity bytes, never from a sidecar, and the 206 varies on Accept-Encoding: `a_range_is_served_from_the_identity_representation`. A 206 is never compressed on the fly: `interactions::compression_leaves_encoded_partial_and_no_transform_answers_as_they_are` |
| §15.3.7 "A server that generates a 206 response MUST generate the following header fields ... if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary." | MUST | covered | `a_206_carries_the_fields_its_200_would` |
| §15.3.7 without If-Range: "a sender MUST generate all of the representation header fields that would have been sent in a 200 (OK) response to the same request" | MUST | covered | Content-Type, Last-Modified, ETag, Accept-Ranges: `a_206_carries_the_fields_its_200_would`, `single_byte_ranges_in_every_form` |
| §15.3.7 "A sender that generates a 206 response to a request with an If-Range header field SHOULD NOT generate other representation header fields beyond those required" | SHOULD | deviation | Content-Type, Last-Modified and Accept-Ranges are sent anyway, as Go's file server sends them. §15.3.7 has the client "MUST inspect a 206 response's Content-Type", and the fields cost a few bytes |
| §15.3.7.1 "the server generating the 206 response MUST generate a Content-Range header field, describing what range of the selected representation is enclosed, and a content consisting of the range" | MUST | covered | `single_byte_ranges_in_every_form`; a file sent from its descriptor: `e2e_sites::a_large_page_is_compressed_on_the_fly_and_a_large_file_is_sent_whole` |

## §15.4.5 304

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "The server generating a 304 response MUST generate any of the following header fields that would have been sent in a 200 (OK) response to the same request: Content-Location, Date, ETag, and Vary; Cache-Control and Expires" | MUST | covered | `a_304_carries_the_fields_its_200_would_and_no_other_metadata` (a sidecar's ETag and Vary, Cache-Control and Expires from a `headers` step, Date). Compressed on the fly: `e2e_sites::a_304_names_the_compressed_representation_it_revalidates` |
| "a sender SHOULD NOT generate representation metadata other than the above listed fields unless said metadata exists for the purpose of guiding cache updates" | SHOULD | covered | No Content-Type, Content-Encoding, Content-Length, Last-Modified, Accept-Ranges or Content-Range: `a_304_carries_the_fields_its_200_would_and_no_other_metadata` |

## §12.5.3 Accept-Encoding and §12.5.5 Vary

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §12.5.3 "A request without any Accept-Encoding header field implies that the user agent has no preferences regarding content codings." | design | covered | The identity bytes: `precompressed_sidecars_follow_accept_encoding` |
| §12.5.3 a coding "is acceptable unless it is accompanied by a qvalue of 0"; `*` stands for every coding not listed; qvalues rank them (§12.4.2) | definition | covered | Highest qvalue, then the `precompressed` order: `precompressed_sidecars_follow_accept_encoding` (`gzip, br;q=0.5`, `br;q=0, gzip`, `*`, `*, br;q=0`, `gzip;q=1.000, br;q=0.999`) |
| §12.4.2 a qvalue ranks `identity` too | definition | deviation | A sidecar the client accepts is preferred to the identity bytes whatever qvalue `identity` has: the client accepts both, and the sidecar is the smaller transfer |
| §8.4.1 "All content codings are case-insensitive"; §8.4.1.3 "A recipient SHOULD consider "x-gzip" to be equivalent to "gzip"." | definition, SHOULD | covered | `BR`, `x-gzip`: `precompressed_sidecars_follow_accept_encoding` |
| §12.5.3 "An Accept-Encoding header field with a field value that is empty implies that the user agent does not want any content coding in response." | definition | covered | `precompressed_sidecars_follow_accept_encoding` |
| §12.5.3 "If a non-empty Accept-Encoding header field is present in a request and none of the available representations for the response have a content coding that is listed as acceptable, the origin server SHOULD send a response without any content coding unless the identity coding is indicated as unacceptable." | SHOULD | covered | `compress, deflate`: `precompressed_sidecars_follow_accept_encoding` |
| §12.1 when nothing is acceptable (`identity;q=0`, `*;q=0`), the origin server "can honor the header field by sending a 406 (Not Acceptable) response or disregard the header field" | MAY | covered | Disregarded: the identity bytes, as a 406 would only break clients. `precompressed_sidecars_follow_accept_encoding` |
| §12.5.5 "An origin server SHOULD send a Vary header field when its algorithm for selecting a representation varies based on aspects of the request message other than the method and target URI" | SHOULD | covered | `Vary: Accept-Encoding` on every answer about a file with a sidecar, identity included: 200 (`precompressed_sidecars_follow_accept_encoding`), 206 (`a_range_is_served_from_the_identity_representation`), 304 (`a_304_carries_the_fields_its_200_would_and_no_other_metadata`), HEAD (`a_head_gets_the_fields_of_its_get`). None for a file without one: `a_file_without_sidecars_does_not_vary`. Merged with a route's Vary: `e2e_sites::portfolio_pages_are_negotiated_compressed_and_varied` |
| §5.3 a field sent on several lines is one list | definition | deviation | Accept-Encoding is read from its first line. A later line can only add codings, which leaves the choice acceptable, or refuse one the first accepted, which no client sends. The preconditions read every line ([#53](https://github.com/GustavoWidman/upstreamer/pull/53)) |

## Methods

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §9.1 "All general-purpose servers MUST support the methods GET and HEAD." | MUST | covered | Every test of this file |
| §15.5.6 "The origin server MUST generate an Allow header field in a 405 response containing a list of the target resource's currently supported methods." | MUST | covered | `Allow: GET, HEAD` for POST, PUT, DELETE, PATCH, OPTIONS: `methods_the_file_server_does_not_answer_get_405_with_allow`; only on a 405 answered locally: `e2e_proxy::a_405_from_files_names_the_methods_files_answer_only_when_answered_locally` ([#20](https://github.com/GustavoWidman/upstreamer/pull/20)) |
| §9.1 "An origin server that receives a request method that is unrecognized or not implemented SHOULD respond with the 501 (Not Implemented) status code." | SHOULD | fixed | An unrecognized method got 405, which §15.5.6 keeps for a method the server knows. [#70](https://github.com/GustavoWidman/upstreamer/pull/70), `a_method_no_server_knows_gets_501` (`BREW`, `PROPFIND`, `get`) |
| §9.3.2 "The HEAD method is identical to GET except that the server MUST NOT send content in the response." | MUST | covered | `a_head_gets_the_fields_of_its_get` (the GET after the HEADs reads its own body); framing in [http1.md](http1.md) |
| §9.3.2 "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET." | SHOULD | covered | Content-Type, Content-Encoding, Content-Length, ETag, Last-Modified, Accept-Ranges, Vary, for identity and each sidecar: `a_head_gets_the_fields_of_its_get`. Compressed on the fly: `e2e_sites::a_head_gets_the_compression_fields_of_its_get_from_a_file_and_from_an_origin` |
| §9.3.2 "a server MAY omit header fields for which a value is determined only while generating the content" | MAY | covered | Nothing is omitted: `a_head_gets_the_fields_of_its_get` |
| §6.6.1 "An origin server with a clock MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses" | MUST | covered | 206: `single_byte_ranges_in_every_form`; 304: `a_304_carries_the_fields_its_200_would_and_no_other_metadata`; 416: `unsatisfiable_ranges_get_416_with_the_current_length` |

## §8.3 Content-Type

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §8.3 "A sender that generates a message containing content SHOULD generate a Content-Type header field in that message unless the intended media type of the enclosed representation is unknown to the sender." | SHOULD | covered | By extension, case-insensitively, from a built-in table; `application/octet-stream` for an unknown extension or none, the type §8.3 has a recipient assume: `content_types_by_extension_with_a_charset_on_text` |
| §8.3.2 the charset parameter | design | covered | `charset=utf-8` on text types (HTML, CSS, JavaScript, plain text, Markdown, XML, CSV): `content_types_by_extension_with_a_charset_on_text` |

## Mapping a path to a file

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §17.3 "an origin server needs to avoid accessing names that have a special significance to the system when mapping the target resource to files" | design | covered | The path is decoded, then dot segments are resolved, so `%2e%2e` and `..%2f` cannot climb; a path that climbs above the root is 400. A NUL names no file (404), and a double-encoded dot is a name: `a_request_path_cannot_leave_the_root` |
| RFC 3986 §2.2: URIs that differ by an encoded reserved character "are not equivalent" | design | deviation | `%2F` is decoded to `/` before the path is resolved, so `/dir%2f..%2fplain.txt` is `/plain.txt`. Routing and the file server see one path, and no escape smuggles a segment past the resolution: `a_request_path_cannot_leave_the_root` |
| Symbolic links | design | deviation | Followed, wherever they point. A client cannot make one; whoever writes the root can, and a site built in the Nix store is often a tree of links into other store paths (`symlinkJoin`): `a_symlink_under_the_root_is_followed` |
| The file server's own sidecars | design | covered | `<file>.br`, `.gz` and `<file><etagSidecar>` are 404 when asked for by name, `the_file_servers_own_sidecars_are_never_served`. The `files` fuzz target checks that every body is a file of the tree and no sidecar |
| A directory | design | covered, deviation | Its first `index` file, with and without a trailing slash, and no listing (404 without an index): `a_directory_answers_with_its_index_and_without_a_redirect`. No redirect adds the slash. The portfolio, the fleet's site with directories of pages, publishes one URL per page without one: its Caddy config sets `disable_canonical_uris`, its routes redirect `/blog/hello/` to `/blog/hello` (`e2e_sites::portfolio_pages_are_negotiated_compressed_and_varied`), and a redirect back would cost every such page a round trip. |
| What is no regular file, such as a named pipe | defense | covered | 404. A pipe is opened without waiting for its writer, which would hold up every connection of the core: `a_named_pipe_is_not_found_and_holds_up_nothing` |
| A file named with a trailing slash | design | covered | 404, as with nginx: a step that matches the file's name does not match that path, so it would go around a guard. `a_file_is_not_found_under_its_name_with_a_slash` |
| What a path costs to remember | defense | fixed | [#114](https://github.com/GustavoWidman/upstreamer/pull/114): the per-core catalog bounds its entries by count and kept a missing path under its whole key, so requests for long paths that do not exist left up to half a gibibyte of keys a core, never expiring under a store root (CWE-770). A missing path is kept only under a key of at most 512 bytes: `lib::files::catalog::tests::a_long_missing_path_is_not_kept` |
| A `files` step inside an error route | design | covered | The error's status, no ETag, no preconditions or ranges: `preconditions_and_ranges_are_ignored_where_the_answer_is_no_2xx` |

## What is left

Nothing that contradicts a MUST once the fixes above are merged. The deviations are the
choices recorded in their rows: mtime-derived and compressed tags sent strong, Content-Type on
a 206 to If-Range, Accept-Encoding from its first line, `%2F` decoded, symbolic links followed,
and no trailing-slash redirect.
