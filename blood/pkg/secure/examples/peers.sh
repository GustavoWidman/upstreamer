#!/bin/sh
# Holds secure_loop against openssl and curl on 127.0.0.1: every suite, group and kind of
# certificate key, HelloRetryRequest, resumption, key updates, large transfers both ways, and
# the alerts that answer what TLS 1.3 refuses.
#
# usage: peers.sh SECURE_LOOP WORKDIR [PORT]
# Needs openssl 3.2 or later, curl built on OpenSSL, and python3. Uses PORT and PORT + 1.
set -u
BIN=$1
W=$2
PORT=${3:-47443}
OPORT=$((PORT + 1))
mkdir -p "$W" && cd "$W" || exit 2

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1"; printf '%s\n' "$2" | tail -6 | sed 's/^/       /'; }
# has NAME TEXT PATTERN...: every pattern is in the text.
has() {
    name=$1; text=$2; shift 2
    for pattern in "$@"; do
        if ! printf '%s\n' "$text" | grep -q -e "$pattern"; then bad "$name (no '$pattern')" "$text"; return; fi
    done
    ok "$name"
}
# lacks NAME TEXT PATTERN: the pattern is not in the text.
lacks() {
    if printf '%s\n' "$2" | grep -q -e "$3"; then bad "$1 (has '$3')" "$2"; else ok "$1"; fi
}

SAN='subjectAltName=DNS:example.test,DNS:*.wild.test,IP:127.0.0.1'
if [ ! -f rsa.pem ]; then
    printf '%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$SAN" >leaf.cnf
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -subj '/CN=peers root' -days 30 \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    leaf() {
        kind=$1; shift
        openssl req -newkey "$@" -nodes -keyout "$kind.key" -out "$kind.csr" -subj '/CN=example.test' 2>/dev/null
        openssl x509 -req -in "$kind.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile leaf.cnf -out "$kind.pem" 2>/dev/null
    }
    leaf p256 ec -pkeyopt ec_paramgen_curve:P-256
    leaf p384 ec -pkeyopt ec_paramgen_curve:P-384
    leaf ed25519 ed25519
    leaf rsa rsa:2048
    # A leaf of an issuer that nobody trusts.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other-ca.key -out other-ca.pem -subj '/CN=another root' -days 30 \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other.key -out other.csr -subj '/CN=example.test' 2>/dev/null
    openssl x509 -req -in other.csr -CA other-ca.pem -CAkey other-ca.key -CAcreateserial -days 30 -extfile leaf.cnf -out other.pem 2>/dev/null
fi
pattern() { python3 -c 'import sys; n=int(sys.argv[1]); sys.stdout.buffer.write((bytes(range(251))*(n//251+1))[:n])' "$1"; }
digest() { openssl dgst -sha256 -r | cut -d' ' -f1; }
BIG=20000000
[ -f big.bin ] || pattern $BIG >big.bin
BIG_SHA=$(digest <big.bin)

SUITES='TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256'

# The server of secure_loop against openssl s_client and curl.

"$BIN" server "$PORT" example.test p256.pem p256.key p384.wild.test p384.pem p384.key \
    ed.wild.test ed25519.pem ed25519.key '*.wild.test' rsa.pem rsa.key \
    self.test none.pem none.key '*.self.test' p256.pem rsa.key 2>server.log &
SERVER=$!
trap 'kill $SERVER 2>/dev/null' EXIT
sleep 0.5
last() { sleep 0.1; tail -1 server.log; }

# sc ARGS...: one request through s_client, which reads until the server closes.
sc() {
    printf 'GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n' |
        timeout 10 openssl s_client -connect "127.0.0.1:$PORT" -CAfile ca.pem -verify_return_error -ign_eof "$@" 2>&1
}

for suite in $SUITES; do
    for group in X25519 P-256 P-384; do
        out=$(sc -servername example.test -ciphersuites "$suite" -groups "$group")
        has "server: $suite over $group" "$out" "Cipher is $suite" 'Verify return code: 0 (ok)' '^hello'
        has "server: $suite over $group, its own view" "$(last)" "suite=$suite resumed=false" 'answered=1 end=closed'
    done
done

for group in X25519 P-256 P-384; do
    out=$(sc -servername example.test -groups "X448:$group" -msg)
    has "server: HelloRetryRequest to $group" "$out" '^hello' 'Verify return code: 0 (ok)'
    n=$(printf '%s\n' "$out" | grep -c 'ClientHello')
    [ "$n" = 2 ] && ok "server: HelloRetryRequest to $group took two hellos" || bad "server: HelloRetryRequest to $group took two hellos" "$n"
done

has 'server: ECDSA P-256 certificate' "$(sc -servername example.test -verify_hostname example.test)" 'Verify return code: 0 (ok)' 'Peer signature type: ecdsa_secp256r1_sha256' '^hello'
has 'server: ECDSA P-384 certificate' "$(sc -servername p384.wild.test -verify_hostname p384.wild.test)" 'Verify return code: 0 (ok)' 'Peer signature type: ecdsa_secp384r1_sha384' '^hello'
has 'server: Ed25519 certificate' "$(sc -servername ed.wild.test -verify_hostname ed.wild.test)" 'Verify return code: 0 (ok)' 'Peer signature type: ed25519' '^hello'
has 'server: RSA certificate by wildcard' "$(sc -servername any.wild.test -verify_hostname any.wild.test)" 'Verify return code: 0 (ok)' 'Peer signature type: rsa_pss_rsae_sha256' '^hello'
for name in self.test under.self.test; do
    openssl s_client -connect "127.0.0.1:$PORT" -servername $name </dev/null 2>/dev/null | openssl x509 >own.pem 2>/dev/null
    out=$(sc -servername $name -CAfile own.pem -verify_hostname $name)
    has "server: a self-signed certificate for $name" "$out" 'Verify return code: 0 (ok)' '^hello'
done
has 'server: the self-signed certificate of a wildcard' "$(openssl x509 -in own.pem -noout -subject -ext subjectAltName -dates)" 'CN=\*.self.test' 'DNS:\*.self.test' 'notBefore=.* 00:00:00'
has 'server: a name in capitals' "$(sc -servername EXAMPLE.test)" '^hello'

for suite in $SUITES; do
    sc -servername example.test -ciphersuites "$suite" -sess_out "sess.$suite" >/dev/null
    out=$(sc -servername example.test -ciphersuites "$suite" -sess_in "sess.$suite")
    has "server: resumption under $suite" "$out" 'Reused, TLSv1.3' '^hello'
    has "server: resumption under $suite, its own view" "$(last)" "suite=$suite resumed=true"
done
out=$(sc -servername example.test -sess_in sess.TLS_AES_128_GCM_SHA256 -groups X448:P-256)
has 'server: resumption across a HelloRetryRequest' "$out" 'Reused, TLSv1.3' '^hello'
out=$(sc -servername any.wild.test -sess_in sess.TLS_AES_128_GCM_SHA256)
has 'server: a ticket for another name is a full handshake' "$out" 'New, TLSv1.3' '^hello'
out=$(sc -servername example.test -sess_in sess.TLS_AES_256_GCM_SHA384 -ciphersuites TLS_AES_128_GCM_SHA256)
has 'server: a ticket of another hash is a full handshake' "$out" 'New, TLSv1.3' '^hello'

has 'server: no middlebox compatibility' "$(sc -servername example.test -no_middlebox)" '^hello'
has 'server: small records from the client' "$(sc -servername example.test -max_send_frag 512 -split_send_frag 64)" '^hello'
has 'server: padded records from the client' "$(sc -servername example.test -record_padding 512)" '^hello'
has 'server: ALPN h2 alone' "$(sc -servername example.test -alpn h2)" 'ALPN protocol: h2'
has 'server: ALPN prefers h2' "$(sc -servername example.test -alpn http/1.1,h2)" 'ALPN protocol: h2'
has 'server: ALPN http/1.1' "$(sc -servername example.test -alpn http/1.1)" 'ALPN protocol: http/1.1' '^hello'

has 'server: TLS 1.2 alone draws protocol_version' "$(sc -servername example.test -tls1_2)" 'SSL alert number 70'
has 'server: TLS 1.2 alone, its own view' "$(last)" 'end=alert 70'
has 'server: an unknown name draws unrecognized_name' "$(sc -servername nope.test)" 'SSL alert number 112'
has 'server: no name draws missing_extension' "$(sc -noservername)" 'SSL alert number 109'
has 'server: no protocol in common draws no_application_protocol' "$(sc -servername example.test -alpn spdy/3)" 'SSL alert number 120'

out=$( (
    printf 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'; sleep 0.4
    printf 'K\n'; sleep 0.4
    printf 'GET /b HTTP/1.1\r\nHost: x\r\n\r\n'; sleep 0.4
    printf 'k\n'; sleep 0.4
    printf 'GET /c HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n'; sleep 0.6
) | timeout 10 openssl s_client -connect "127.0.0.1:$PORT" -CAfile ca.pem -servername example.test 2>&1)
n=$(printf '%s\n' "$out" | grep -c '^hello')
k=$(printf '%s\n' "$out" | grep -c 'KEYUPDATE')
[ "$n" = 3 ] && [ "$k" = 2 ] && ok 'server: key updates, asked back and not' || bad 'server: key updates, asked back and not' "$out"
has 'server: key updates, its own view' "$(last)" 'answered=3 end=closed'

raw=$(python3 - "$PORT" <<'EOF'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
print(s.recv(64).hex())
EOF
)
has 'server: cleartext HTTP draws a cleartext unexpected_message' "$raw" '^1503030002020a$'

CURL="curl -sS --http1.1 --cacert ca.pem --resolve example.test:$PORT:127.0.0.1 --max-time 60"
for suite in $SUITES; do
    got=$($CURL --tls13-ciphers "$suite" "https://example.test:$PORT/bytes/$BIG" | digest)
    [ "$got" = "$BIG_SHA" ] && ok "server: curl reads $BIG bytes under $suite" || bad "server: curl reads $BIG bytes under $suite" "$got"
done
got=$($CURL -H 'Expect:' --data-binary @big.bin "https://example.test:$PORT/count")
has "server: curl sends $BIG bytes" "$got" "^$BIG $BIG_SHA\$"
got=$($CURL "https://example.test:$PORT/one" "https://example.test:$PORT/two" | grep -c hello)
[ "$got" = 2 ] && ok 'server: two requests on one connection' || bad 'server: two requests on one connection' "$got"
has 'server: two requests on one connection, its own view' "$(last)" 'answered=2 end=closed'
out=$(curl -sS --http1.1 --cacert ca.pem --resolve "example.test:$PORT:127.0.0.1" --tls-max 1.2 "https://example.test:$PORT/" 2>&1)
has 'server: curl held to TLS 1.2 is refused' "$out" 'protocol version'

kill $SERVER 2>/dev/null
wait $SERVER 2>/dev/null

# The client of secure_loop against openssl s_server.

serve() {
    openssl s_server -accept "$OPORT" -tls1_3 "$@" >s_server.out 2>s_server.err &
    PEER=$!
    sleep 0.5
}
done_serving() { kill $PEER 2>/dev/null; wait $PEER 2>/dev/null; }
cl() { timeout 60 "$BIN" client "$OPORT" "$@" 2>&1; }
line() { printf '%s\n' "$1" | sed -n "$2p"; }

for kind in p256 p384 ed25519 rsa; do
    serve -cert $kind.pem -key $kind.key -www
    out=$(cl example.test ca.pem get:/ 2)
    has "client: a $kind certificate" "$(line "$out" 1)" 'resumed=false end=closed' 'first=HTTP/1.0 200 ok'
    has "client: resumption after a $kind certificate" "$(line "$out" 2)" 'resumed=true end=closed' 'first=HTTP/1.0 200 ok'
    done_serving
done

for suite in $SUITES; do
    for group in X25519 P-256 P-384; do
        serve -cert p256.pem -key p256.key -www -ciphersuites "$suite" -groups "$group"
        out=$(cl example.test ca.pem get:/ 2)
        has "client: $suite over $group" "$(line "$out" 1)" "suite=$suite resumed=false end=closed" 'first=HTTP/1.0 200 ok'
        has "client: $suite over $group, resumed" "$(line "$out" 2)" "suite=$suite resumed=true end=closed"
        done_serving
    done
done

serve -cert p256.pem -key p256.key -www
has 'client: an address as the name' "$(cl 127.0.0.1 ca.pem get:/ 1)" 'resumed=false end=closed' 'first=HTTP/1.0 200 ok'
has 'client: a name the certificate lacks' "$(cl nope.test ca.pem get:/ 1)" 'end=alert 42'
has 'client: a name the certificate lacks, unverified' "$(cl nope.test skip get:/ 1)" 'end=closed' 'first=HTTP/1.0 200 ok'
done_serving

serve -cert other.pem -key other.key -www
has 'client: an unknown issuer draws unknown_ca' "$(cl example.test ca.pem get:/ 1)" 'end=alert 48'
has 'client: an unknown issuer, unverified' "$(cl example.test skip get:/ 2 | tail -1)" 'resumed=true end=closed' 'first=HTTP/1.0 200 ok'
done_serving

serve -cert p256.pem -key p256.key -www -no_middlebox
has 'client: a server without middlebox compatibility' "$(cl example.test ca.pem get:/ 1)" 'end=closed' 'first=HTTP/1.0 200 ok'
done_serving

serve -cert p256.pem -key p256.key -www -verify 1
has 'client: a server that asks for a certificate' "$(cl example.test ca.pem get:/ 1)" 'end=closed' 'first=HTTP/1.0 200 ok'
done_serving

serve -cert p256.pem -key p256.key -www -num_tickets 0
has 'client: no ticket, no resumption' "$(cl example.test ca.pem get:/ 2 | tail -1)" 'resumed=false end=closed'
done_serving

# openssl refuses the hello itself; a server that answered it with TLS 1.2 would get the same alert back.
openssl s_server -accept "$OPORT" -tls1_2 -cert p256.pem -key p256.key -www >s_server.out 2>s_server.err &
PEER=$!
sleep 0.5
has 'client: a TLS 1.2 server ends in protocol_version' "$(cl example.test ca.pem get:/ 1)" 'suite=none .*alert 70'
done_serving

for extra in '' '-max_send_frag 700' '-record_padding 1024'; do
    serve -cert p256.pem -key p256.key -HTTP $extra
    has "client: reads $BIG bytes ${extra:-in full records}" "$(cl example.test ca.pem get:/big.bin 1)" "end=closed bytes=$BIG sha256=$BIG_SHA"
    done_serving
done

# s_server writes what it reads to standard output for as long as its own input stays open.
rm -f hold && mkfifo hold
for suite in $SUITES; do
    sleep 30 >hold &
    HOLD=$!
    openssl s_server -accept "$OPORT" -tls1_3 -cert p256.pem -key p256.key -quiet -ciphersuites "$suite" <hold >got.bin 2>s_server.err &
    PEER=$!
    sleep 0.5
    out=$(cl example.test ca.pem send:$BIG 1)
    sleep 0.5
    done_serving
    kill $HOLD 2>/dev/null
    got=$(digest <got.bin)
    [ "$got" = "$BIG_SHA" ] && ok "client: sends $BIG bytes under $suite" || bad "client: sends $BIG bytes under $suite" "$out $(wc -c <got.bin)"
done

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
