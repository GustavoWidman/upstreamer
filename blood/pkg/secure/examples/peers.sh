#!/bin/sh
# Holds secure_loop against openssl and curl on 127.0.0.1, under TLS 1.3 and under TLS 1.2:
# every suite, group and kind of certificate key, HelloRetryRequest, resumption, key updates,
# large transfers both ways, and the alerts that answer what is refused.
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
# One file as openssl writes it: an EC key after its curve, the certificate printed above its
# block, and the issuer.
if [ ! -f one.pem ]; then
    openssl ecparam -name prime256v1 -genkey -out one.key 2>/dev/null
    openssl req -new -key one.key -out one.csr -subj '/CN=example.test' 2>/dev/null
    openssl x509 -req -in one.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile leaf.cnf -text -out one.crt 2>/dev/null
    cat one.key one.crt ca.pem >one.pem
fi
pattern() { python3 -c 'import sys; n=int(sys.argv[1]); sys.stdout.buffer.write((bytes(range(251))*(n//251+1))[:n])' "$1"; }
digest() { openssl dgst -sha256 -r | cut -d' ' -f1; }
BIG=20000000
[ -f big.bin ] || pattern $BIG >big.bin
BIG_SHA=$(digest <big.bin)

SUITES='TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256'
# The suites of TLS 1.2 as openssl names them, by the kind of key that signs the exchange.
OLDER='AES128-GCM-SHA256 AES256-GCM-SHA384 CHACHA20-POLY1305'

# The server of secure_loop against openssl s_client and curl.

"$BIN" server "$PORT" example.test p256.pem p256.key p384.wild.test p384.pem p384.key \
    ed.wild.test ed25519.pem ed25519.key '*.wild.test' rsa.pem rsa.key \
    one.wild.test one.pem one.pem self.test none.pem none.key '*.self.test' p256.pem rsa.key 2>server.log &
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
has 'server: key, printed certificate and issuer in one file' "$(grep -c -e 'BEGIN EC PARAMETERS' -e 'Signature Algorithm' -e 'BEGIN CERTIFICATE' one.pem)
$(sc -servername one.wild.test -verify_hostname one.wild.test)" '^[4-9]$' 'Verify return code: 0 (ok)' 'Peer signature type: ecdsa_secp256r1_sha256' '^hello'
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

has 'server: TLS 1.3 for a client that offers both' "$(sc -servername example.test)" 'New, TLSv1.3' '^hello'
has 'server: TLS 1.3 for a client that offers both, its own view' "$(last)" 'tls=1.3 '

# TLS 1.2, for the clients that speak nothing newer.
# A client of TLS 1.2 takes an ECDSA certificate only on a curve it lists (RFC 8422 §5.1.1):
# P-256 stays on the list beside X25519, and the P-384 certificate answers for P-384 alone.
for cipher in $OLDER; do
    for case in 'X25519 example.test X25519:P-256 X25519' 'P-256 example.test P-256 prime256v1' 'P-384 p384.wild.test P-384 secp384r1'; do
        set -- $case
        out=$(sc -servername "$2" -tls1_2 -cipher "ECDHE-ECDSA-$cipher" -groups "$3")
        has "server: TLS 1.2 ECDHE-ECDSA-$cipher over $1" "$out" "New, TLSv1.2, Cipher is ECDHE-ECDSA-$cipher" "Peer Temp Key: .*$4" \
            'Verify return code: 0 (ok)' 'Extended master secret: yes' 'Secure Renegotiation IS supported' '^hello'
        has "server: TLS 1.2 ECDHE-ECDSA-$cipher over $1, its own view" "$(last)" 'tls=1.2 ' 'resumed=false' 'answered=1 end=closed'
        out=$(sc -servername any.wild.test -tls1_2 -cipher "ECDHE-RSA-$cipher" -groups "$1")
        has "server: TLS 1.2 ECDHE-RSA-$cipher over $1" "$out" "New, TLSv1.2, Cipher is ECDHE-RSA-$cipher" "Peer Temp Key: .*$4" 'Verify return code: 0 (ok)' '^hello'
    done
done
has 'server: TLS 1.2 for a client that offers nothing newer' "$(sc -servername example.test -no_tls1_3)" 'New, TLSv1.2' '^hello'
has 'server: TLS 1.2 ECDSA P-384 certificate' "$(sc -servername p384.wild.test -tls1_2)" 'Verify return code: 0 (ok)' 'Peer signature type: ecdsa_secp384r1_sha384' '^hello'
has 'server: TLS 1.2 Ed25519 certificate' "$(sc -servername ed.wild.test -tls1_2)" 'Verify return code: 0 (ok)' 'Peer signature type: ed25519' '^hello'
has 'server: TLS 1.2 RSA certificate signs with RSA-PSS' "$(sc -servername any.wild.test -tls1_2)" 'Verify return code: 0 (ok)' 'Peer signature type: rsa_pss_rsae_sha256' '^hello'
for hash in sha256 sha384 sha512; do
    out=$(sc -servername any.wild.test -tls1_2 -sigalgs "rsa_pkcs1_$hash")
    has "server: TLS 1.2 RSA certificate signs with PKCS #1 and $hash" "$out" 'Verify return code: 0 (ok)' "Peer signature type: rsa_pkcs1_$hash" '^hello'
done
has 'server: TLS 1.2 with an ECDSA suite alone for an RSA certificate' "$(sc -servername any.wild.test -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256)" 'SSL alert number 40'
has 'server: TLS 1.2 without an AEAD or forward secrecy' "$(sc -servername any.wild.test -tls1_2 -cipher 'ECDHE-RSA-AES128-SHA:AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256')" 'SSL alert number 40'
has 'server: TLS 1.2 ALPN prefers h2' "$(sc -servername example.test -tls1_2 -alpn http/1.1,h2)" 'ALPN protocol: h2'
has 'server: TLS 1.2 ALPN http/1.1' "$(sc -servername example.test -tls1_2 -alpn http/1.1)" 'ALPN protocol: http/1.1' '^hello'
has 'server: TLS 1.2 no protocol in common' "$(sc -servername example.test -tls1_2 -alpn spdy/3)" 'SSL alert number 120'
has 'server: TLS 1.2 an unknown name' "$(sc -servername nope.test -tls1_2)" 'SSL alert number 112'
has 'server: TLS 1.2 no name' "$(sc -noservername -tls1_2)" 'SSL alert number 109'
has 'server: TLS 1.2 a name in capitals' "$(sc -servername EXAMPLE.test -tls1_2)" '^hello'
has 'server: TLS 1.2 small records from the client' "$(sc -servername example.test -tls1_2 -max_send_frag 512 -split_send_frag 64)" '^hello'
has 'server: TLS 1.2 as a fallback is refused' "$(sc -servername example.test -tls1_2 -fallback_scsv)" 'SSL alert number 86'
has 'server: TLS 1.1 draws protocol_version' "$(sc -servername example.test -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0')" 'SSL alert number 70'
has 'server: TLS 1.1 draws protocol_version, its own view' "$(last)" 'tls=none ' 'end=alert 70'

for cipher in $OLDER; do
    sc -servername example.test -tls1_2 -cipher "ECDHE-ECDSA-$cipher" -sess_out "sess12.$cipher" >/dev/null
    out=$(sc -servername example.test -tls1_2 -sess_in "sess12.$cipher")
    has "server: TLS 1.2 resumption under $cipher" "$out" "Reused, TLSv1.2, Cipher is ECDHE-ECDSA-$cipher" '^hello'
    has "server: TLS 1.2 resumption under $cipher, its own view" "$(last)" 'tls=1.2 ' 'resumed=true'
done
out=$(sc -servername any.wild.test -tls1_2 -sess_in sess12.AES128-GCM-SHA256)
has 'server: a TLS 1.2 ticket for another name is a full handshake' "$out" 'New, TLSv1.2' '^hello'
out=$(sc -servername example.test -tls1_2 -sess_in sess12.AES128-GCM-SHA256 -cipher ECDHE-ECDSA-AES256-GCM-SHA384)
has 'server: a TLS 1.2 ticket for a suite no longer offered is a full handshake' "$out" 'New, TLSv1.2' '^hello'
out=$(sc -servername example.test -sess_in sess12.AES128-GCM-SHA256)
has 'server: a TLS 1.2 ticket resumes nothing under TLS 1.3' "$out" 'New, TLSv1.3' '^hello'
out=$(sc -servername example.test -tls1_2 -sess_in sess.TLS_AES_128_GCM_SHA256)
has 'server: a TLS 1.3 ticket resumes nothing under TLS 1.2' "$out" 'New, TLSv1.2' '^hello'

out=$( (
    printf 'GET /a HTTP/1.1\r\nHost: x\r\n\r\n'; sleep 0.4
    printf 'R\n'; sleep 0.8
) | timeout 10 openssl s_client -connect "127.0.0.1:$PORT" -CAfile ca.pem -servername example.test -tls1_2 2>&1)
has 'server: a TLS 1.2 renegotiation draws unexpected_message' "$out" '^hello' 'RENEGOTIATING' 'SSL alert number 10'
has 'server: a TLS 1.2 renegotiation, its own view' "$(last)" 'answered=1 end=alert 10'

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
for cipher in $OLDER; do
    got=$($CURL --tls-max 1.2 --ciphers "ECDHE-ECDSA-$cipher" "https://example.test:$PORT/bytes/$BIG" | digest)
    [ "$got" = "$BIG_SHA" ] && ok "server: curl reads $BIG bytes under TLS 1.2 and $cipher" || bad "server: curl reads $BIG bytes under TLS 1.2 and $cipher" "$got"
    has "server: curl reads $BIG bytes under TLS 1.2 and $cipher, its own view" "$(last)" 'tls=1.2 ' 'answered=1'
done
got=$($CURL --tls-max 1.2 -H 'Expect:' --data-binary @big.bin "https://example.test:$PORT/count")
has "server: curl sends $BIG bytes under TLS 1.2" "$got" "^$BIG $BIG_SHA\$"
got=$($CURL --tls-max 1.2 "https://example.test:$PORT/one" "https://example.test:$PORT/two" | grep -c hello)
[ "$got" = 2 ] && ok 'server: two requests on one TLS 1.2 connection' || bad 'server: two requests on one TLS 1.2 connection' "$got"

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

# A server that speaks both versions, and servers held to TLS 1.2.
serve_any() {
    openssl s_server -accept "$OPORT" "$@" >s_server.out 2>s_server.err &
    PEER=$!
    sleep 0.5
}
serve_any -cert p256.pem -key p256.key -www
has 'client: TLS 1.3 with a server that speaks both' "$(cl example.test ca.pem get:/ 1)" 'tls=1.3 ' 'end=closed' 'first=HTTP/1.0 200 ok'
done_serving

for kind in p256 p384 ed25519 rsa; do
    serve_any -tls1_2 -cert $kind.pem -key $kind.key -www
    has "client: TLS 1.2 with a $kind certificate" "$(cl example.test ca.pem get:/ 1)" 'tls=1.2 ' 'resumed=false end=closed' 'first=HTTP/1.0 200 ok'
    done_serving
done
for cipher in $OLDER; do
    for group in X25519 P-256 P-384; do
        serve_any -tls1_2 -cert p256.pem -key p256.key -www -cipher "ECDHE-ECDSA-$cipher" -groups "$group"
        has "client: TLS 1.2 ECDHE-ECDSA-$cipher over $group" "$(cl example.test ca.pem get:/ 1)" 'tls=1.2 ' 'end=closed' 'first=HTTP/1.0 200 ok'
        done_serving
        serve_any -tls1_2 -cert rsa.pem -key rsa.key -www -cipher "ECDHE-RSA-$cipher" -groups "$group"
        has "client: TLS 1.2 ECDHE-RSA-$cipher over $group" "$(cl example.test ca.pem get:/ 1)" 'tls=1.2 ' 'end=closed' 'first=HTTP/1.0 200 ok'
        done_serving
    done
done
for sigalg in rsa_pkcs1_sha256 rsa_pkcs1_sha384 rsa_pkcs1_sha512 rsa_pss_rsae_sha384; do
    serve_any -tls1_2 -cert rsa.pem -key rsa.key -www -sigalgs $sigalg
    has "client: TLS 1.2 key exchange signed with $sigalg" "$(cl example.test ca.pem get:/ 1)" 'tls=1.2 ' 'end=closed' 'first=HTTP/1.0 200 ok'
    done_serving
done
serve_any -tls1_2 -cert p256.pem -key p256.key -www
has 'client: TLS 1.2 an address as the name' "$(cl 127.0.0.1 ca.pem get:/ 1)" 'tls=1.2 ' 'end=closed' 'first=HTTP/1.0 200 ok'
has 'client: TLS 1.2 a name the certificate lacks' "$(cl nope.test ca.pem get:/ 1)" 'end=alert 42'
has 'client: TLS 1.2 a name the certificate lacks, unverified' "$(cl nope.test skip get:/ 1)" 'end=closed' 'first=HTTP/1.0 200 ok'
has 'client: TLS 1.2 connections one after another' "$(cl example.test ca.pem get:/ 2 | tail -1)" 'tls=1.2 ' 'resumed=false end=closed' 'first=HTTP/1.0 200 ok'
done_serving
serve_any -tls1_2 -cert other.pem -key other.key -www
has 'client: TLS 1.2 an unknown issuer draws unknown_ca' "$(cl example.test ca.pem get:/ 1)" 'end=alert 48'
has 'client: TLS 1.2 an unknown issuer, unverified' "$(cl example.test skip get:/ 1)" 'tls=1.2 ' 'end=closed' 'first=HTTP/1.0 200 ok'
done_serving
serve_any -tls1_2 -cert p256.pem -key p256.key -www -verify 1
has 'client: TLS 1.2 a server that asks for a certificate' "$(cl example.test ca.pem get:/ 1)" 'tls=1.2 ' 'end=closed' 'first=HTTP/1.0 200 ok'
done_serving
# openssl answers a hello that offers nothing so old with the alert itself.
serve_any -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' -cert p256.pem -key p256.key -www
has 'client: a TLS 1.1 server ends in protocol_version' "$(cl example.test ca.pem get:/ 1)" 'tls=none suite=none .*alert 70'
done_serving
for cipher in $OLDER; do
    serve_any -tls1_2 -cert p256.pem -key p256.key -HTTP -cipher "ECDHE-ECDSA-$cipher"
    has "client: reads $BIG bytes under TLS 1.2 and $cipher" "$(cl example.test ca.pem get:/big.bin 1)" 'tls=1.2 ' "end=closed bytes=$BIG sha256=$BIG_SHA"
    done_serving
done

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
for cipher in $OLDER; do
    sleep 30 >hold &
    HOLD=$!
    openssl s_server -accept "$OPORT" -tls1_2 -cert p256.pem -key p256.key -quiet -cipher "ECDHE-ECDSA-$cipher" <hold >got.bin 2>s_server.err &
    PEER=$!
    sleep 0.5
    out=$(cl example.test ca.pem send:$BIG 1)
    sleep 0.5
    done_serving
    kill $HOLD 2>/dev/null
    got=$(digest <got.bin)
    [ "$got" = "$BIG_SHA" ] && ok "client: sends $BIG bytes under TLS 1.2 and $cipher" || bad "client: sends $BIG bytes under TLS 1.2 and $cipher" "$out $(wc -c <got.bin)"
done

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
