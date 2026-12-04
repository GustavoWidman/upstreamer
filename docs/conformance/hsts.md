# HSTS conformance

What RFC 6797 (HTTP Strict Transport Security) requires of upstreamer as an HSTS Host, the
server side of the protocol, and what shows it holds. The user agent's rules (§8, §12) are
listed where they constrain what a server should send. RFC 9325 §3.2 asks web servers to use
HSTS; [tls-acme.md](tls-acme.md) points here for it.

A TLS site sends `Strict-Transport-Security` as its `tls.hsts` option says (see
[config.md](../config.md#tls)). Left unset, the policy is `max-age=31536000` exactly when the
site's plain HTTP requests are redirected: `redirectHttp` on, the site on the default addresses,
and a `listen.http` address to redirect on. The value is built once, when the config is
compiled (`hsts` in `src/plan/compile.rs`), and added in the pipeline's final header edits
(`finalize` in `src/pipeline.rs`).

## Reading the table

- **Level** is the requirement's keyword. *design* marks a choice no RFC makes, recorded
  because a browser sees it.
- **Status**: *covered* means a test holds the behavior today; *deviation* means upstreamer
  does otherwise on purpose, for the reason given; *untested* means the code cited holds it by
  construction and no test drives it; *n/a* means the requirement does not bind a
  server, kept because it shapes what a server sends.
- **Evidence** names the test that fails if the behavior breaks. Unqualified names are tests of
  `tests/conformance_hsts.rs`, which drive the binary over HTTP/1.1 on TLS, HTTP/2 and HTTP/3
  with a site answering itself, a 404 and an origin. `pipeline::…`, `compile::…` and
  `config::…` are unit tests of `src/pipeline.rs`, `src/plan/compile.rs` and
  `src/config/mod.rs`.

## §6.1 The field

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §7.1: the STS header field "MUST satisfy the grammar specified above" (§6.1: `directive *( ";" [ directive ] )`, `directive-name [ "=" directive-value ]`) | MUST | covered | The value is `max-age=<n>`, then `; includeSubDomains` and `; preload` when set, nothing else: `compile::hsts_set_on_a_site_overrides_the_default`, `a_site_policy_is_sent_as_written` |
| "All directives MUST appear only once in an STS header field." | MUST | covered | Each directive is a field of the policy, written at most once: same tests |
| §6.1.1 "The REQUIRED "max-age" directive" | MUST | covered | `maxAge` cannot be left out of a policy (it defaults to a year), so every value starts with it: `a_redirected_site_sends_hsts_on_every_secure_response` |
| §6.1.1 "A max-age value of zero (i.e., "max-age=0") signals the UA to cease regarding the host as a Known HSTS Host" | definition | covered | `maxAge: 0` is accepted and sent, the way a site withdraws a policy: `max_age_zero_is_sent_to_end_a_policy`, `config::hsts_is_a_boolean_or_a_policy` |
| §6.1.2 "The OPTIONAL "includeSubDomains" directive" | MAY | covered | Off unless the site sets it, since it binds names this site may not serve: `compile::hsts_set_on_a_site_overrides_the_default`, `a_site_policy_is_sent_as_written` |
| `preload` (not an RFC 6797 directive) asks the hstspreload.org list to take the site, which takes only `includeSubDomains` with a max-age of a year or more | design | covered | `check` refuses `preload` otherwise, at `/sites/<n>/tls/hsts/preload`: `compile::hsts_preload_needs_include_sub_domains_and_a_year` |

## §7.1 Responses over secure transport

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "an HSTS Host SHOULD include in its response message an STS header field" | SHOULD | covered | Every response of a redirected site over TLS carries it, over HTTP/1.1, HTTP/2 and HTTP/3: one answered by a step, a 404 and one from an origin: `a_redirected_site_sends_hsts_on_every_secure_response`. Error routes, redirects, files and 304s go through the same final edit (`finalize`). |
| The same SHOULD, for a TLS site that does not redirect its plain HTTP | SHOULD | deviation | No policy unless the site sets `hsts`. §8.3 has a browser rewrite `http://name:port/` to `https://name:port/` for every port of a Known HSTS Host, so the policy would cut off a plain-HTTP service under the same name that this proxy, or another server, answers. A site that keeps its names off plain HTTP (the redirect) has none to cut off. `a_site_without_the_redirect_sends_hsts_only_when_set`, `compile::hsts_is_on_by_default_exactly_where_plain_http_is_redirected` |
| "If an STS header field is included, the HSTS Host MUST include only one such header field." | MUST | covered | The site's policy is added only to a response without one, so an origin's field passes alone, and a `headers` step that sets the field replaces every one: `an_origins_hsts_is_kept_and_a_headers_step_has_the_last_word`, `pipeline::hsts_goes_on_responses_over_tls_that_carry_none`, `pipeline::a_headers_step_replaces_or_removes_hsts`. An origin that sends two fields gets both passed on, as for any field it repeats. |
| Which policy wins when the site, an origin and a `headers` step each have one | design | covered | The site's policy goes first in the final header edits, only where the response has none; site `headers` and `headers` steps run after it and can set or remove the field for part of a site: `an_origins_hsts_is_kept_and_a_headers_step_has_the_last_word`, `pipeline::a_headers_step_replaces_or_removes_hsts` |
| §7.1 "Establishing a given host as a Known HSTS Host ... MAY be accomplished over HTTP"; "a client-side pre-loaded Known HSTS Host list, MAY also be used" | MAY | covered | The field is the mechanism; the preload list is the site's choice through `preload`, row above |

## §7.2 Responses over plain HTTP

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| "it SHOULD send an HTTP response message containing a status code indicating a permanent redirect, such as status code 301" | SHOULD | covered | 308, a permanent redirect that keeps the method, for every plain request to a site with `redirectHttp`: `the_plain_http_redirect_carries_no_hsts` |
| "An HSTS Host MUST NOT include the STS header field in HTTP responses conveyed over non-secure transport." | MUST | covered | The field is added only on a connection whose scheme is https, and no policy is compiled for a plain site or for the redirect: `the_plain_http_redirect_carries_no_hsts`, `pipeline::hsts_goes_on_responses_over_tls_that_carry_none`. A `headers` step on a plain site can still write the field; the browser ignores it there (§8.1). |

## §8 What a browser does with it

| Requirement | Level | Status | Evidence |
|---|---|---|---|
| §8.1 the UA notes the policy only if "there are no underlying secure transport errors or warnings" | n/a | | A site answering with its self-signed fallback certificate (its files missing, or ACME not yet issued) sends the field all the same; a browser ignores it until the real certificate is served, so nothing is pinned to a certificate it rejected. |
| §8.1 "If the max-age header field value token has a value of zero, the UA MUST remove its cached HSTS Policy information" | n/a | | Why `maxAge: 0` is accepted: send it for a while before turning `hsts` off, or browsers keep the old policy until it runs out. |
| §8.1 "the UA MUST process only the first such header field" | n/a | | upstreamer never adds a second (§7.1 above). |
| §8.3 step 5: "if the URI contains an explicit port component that is not equal to "80", the port component value MUST be preserved" | n/a | | The reason the policy is off by default for a site that does not redirect its plain HTTP (§7.1 above). |
| Responses for no site: a TLS request for a name no site has (421), and errors raised before a request reaches a site (a malformed request, a head over the limits, a timeout) | design | untested | No site, so no policy: the policy belongs to a site's names, and these answers are for none of them (`handle` in `src/pipeline.rs` answers them before `finalize`). |
