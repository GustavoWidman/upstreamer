# Fuzz targets

cargo-fuzz targets for every place upstreamer reads bytes it does not control: what clients
send, and what the servers it calls (origins, an ACME CA, the Kubernetes API) answer. Each
target checks invariants, not only the absence of a panic, and runs under AddressSanitizer.

The targets call into the crate through its `internals` feature (`upstreamer::codec`,
`upstreamer::h2`, `upstreamer::fuzz`), which is not part of its API.

## Targets

| target | input | what must hold |
|---|---|---|
| `request` | an HTTP/1.1 request head | an accepted head is forwarded as bytes that parse back to the same request |
| `response` | an origin's HTTP/1.1 response head | an accepted head is relayed as bytes that parse back to the same response |
| `chunked` | a chunked body | scanning agrees whole and split at any point, decoding agrees with scanning, decoded data re-encoded decodes the same |
| `h1_conn` | the bytes of a client on an HTTP/1.1 connection: pipelined requests, bodies, `Expect`, upgrades | the connection ends, and the client reads a response per request in order, each well framed, nothing after one that closes |
| `h2_frames` | a client's HTTP/2 frames into the protocol engine | no panic, bounded output, whole frames, response blocks that decode in step with the encoder, windows within RFC 9113's bounds, streams within the limit, request bodies held within the windows |
| `h2_origin` | an origin's HTTP/2 frames into the engine that sends it requests | no panic, bounded output, whole frames, request blocks that decode in step with the encoder, DATA within the windows the origin granted, heads and trailers within their limits and without a field that frames a message, bodies of the declared length, no request left waiting for a wake-up that does not come |
| `h2_hpack` | an HPACK field block | what decodes survives the encoder and a second decoder; output bounded by the input |
| `h2_conn` | a client's HTTP/2 frames through the connection driver | the connection ends, frames are whole, blocks decode, HEADERS and DATA only on streams the client opened, DATA within the windows the client granted |
| `h3_conn` | the streams a client opens on an HTTP/3 connection (control, QPACK, request, any other type) and the reads each arrives in, with streams that end, stay open or are reset | the connection ends, no head is handed over past the field section limit, a head the driver accepts has a target, a host and fields an HTTP/1.1 origin can take, no more body arrives than the client sent, a body is of the length its head declared, the server's output is bounded, a response it ends is a HEADERS frame and whole DATA frames |
| `files` | a request target and conditional and range headers, against a real tree with files beside its root | a clean path stays clean and cleans to itself again, nothing outside the root is served, ranges lie within their file, a stripped prefix leaves an upstream target that names the path the routes saw |
| `trust` | `CF-Connecting-IP`, `X-Real-IP` and `X-Forwarded-For` values from trusted and untrusted peers | only a trusted peer names the client, the client is an address its header holds (the rightmost untrusted one of a chain), the chain sent upstream ends with the peer |
| `route` | a request through the fleet's configs and `tests/fixtures/fuzz/route.json` | a clean path, header fields without control bytes after every template edit, an upstream target that names the routed path, an upstream head that parses back whole, keys that hash consistently |
| `acme` | a CA's response, read to close | bodies framed by length or by chunks read back the same, every URL the client would follow parses back to itself |
| `kube` | an API server's list or watch response, cut into reads of any size | one byte at a time, any size or all at once give the same lines, endpoints and failure |
| `tls` | a client's bytes after the TLS handshake: raw bytes, records sealed with its keys (any content type, length and padding), and sealed records with a byte changed, for each cipher suite | only the records the client sealed, unchanged, open, and each yields the bytes sealed in it |
| `tunnel` | the message that carries a tunnel or a forward's connection from a predecessor to its successor at a handover | an error or a tunnel within every bound of the encoding, which encodes back to the same bytes; its TLS state makes a session that exports the same state, or none |
| `cache_policy` | an origin's response, two requests, a 304 and a clock, with a step's defaults | `no-store`, `private` and Set-Cookie are never stored, an answer never gets younger or fresher as time passes, the order and case of the fields change nothing, a 304 leaves what describes the body and merged twice is merged once, a request matches the stored values exactly when it writes the same ones, the reduced Accept-Encoding accepts the same codings |
| `cache_index` | the index that a cache on disk leaves to the next process, as it is and with the checksum it lacks | every object it names is inside a segment that it names, and its URL and key inside its record |
| `cache_handover` | what the process before sends of its cache in memory, after the line that names the format | every length is within its bound before memory is taken for it, and the store holds no more than its size |

`h1_conn` and `h2_conn` serve one connection per input with the real drivers on one end of a
Unix socket pair. The routes behind it answer from memory, from files, with compression, by
redirect and error route, and through an origin running in the same process. Tokio's clock
is paused, so every timeout passes at once. A connection still open after an hour of that
clock fails the input.

`h3_conn` has no QUIC under it. The HTTP/3 layer reads the input's streams from memory, with
the limits the HTTP/3 driver gives it. Each request is treated as the driver treats it up to
the routes: its head within the header timeout, the verdict on it, its body, a response.

`http.dict`, `h2.dict`, `tls.dict`, `tunnel.dict` and `cache.dict` are libFuzzer dictionaries
for the HTTP/1.1, HTTP/2, TLS record, tunnel and cache targets.

## Running

The targets need a nightly compiler. The flake's `fuzz` shell has one, and cargo-fuzz:

```sh
nix develop .#fuzz
cd fuzz
cargo fuzz list
cargo fuzz run h1_conn corpus/h1_conn seeds/h1_conn -- -dict=http.dict -max_total_time=600
```

libFuzzer adds what it finds to the first directory, the working corpus, which is not
committed. `seeds/<target>` is the committed starting corpus, read but never written.
Useful libFuzzer options: `-max_total_time=<s>`, `-jobs=<n> -workers=<n>`, `-timeout=20`,
`-rss_limit_mb=4096`, `-max_len=65536`.

## A crash

libFuzzer writes the input to `artifacts/<target>/crash-<sha1>` (or `timeout-`, `oom-`).

```sh
cargo fuzz run h1_conn artifacts/h1_conn/crash-<sha1>       # reproduce it
cargo fuzz tmin h1_conn artifacts/h1_conn/crash-<sha1>      # minimize it
cargo fuzz fmt h1_conn artifacts/h1_conn/minimized-from-<sha1>  # print it
```

Fix it with a unit test in the crate that reproduces the crash, and add the input to
`seeds/<target>` so every later run starts from it.

## Corpora

```sh
cargo fuzz cmin h1_conn corpus/h1_conn       # minimize the working corpus in place
# Refresh the committed seeds: the smallest set covering both.
mkdir new && cargo fuzz run h1_conn new seeds/h1_conn corpus/h1_conn -- -merge=1
```

Keep `seeds/` minimized, well under a few megabytes in all.

## CI

A pull request that changes the crate runs the targets that reach what it changes, from
`seeds/`, as many at once as the runner has cores (`.github/scripts/fuzz`). They share one
minute. The table `FUZZ` in `.github/scripts/plan.py` names the targets for the parts of the
crate that few of them reach; for any other part they all run.

Once a day `.github/workflows/fuzz.yml` runs each target for 15 minutes from the corpora that
earlier runs left as artifacts, minimizes them and keeps them. A crash fails the run, and its
input is uploaded as an artifact.
