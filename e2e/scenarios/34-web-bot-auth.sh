#!/bin/bash
# 34: Web Bot Auth (RFC 9421) end-to-end in native mode.
#
# A signed agent's request goes the way of any other until the gate stops it.
# Where nginx then asks the admin daemon for the challenge, it asks as well
# whether the signature verifies, and the daemon holds it to the operator's JWK
# directory (served by the fake operator vhost https://nginx:9444/ inside the
# compose network, fixtures in e2e/docker/wba/).  For one that verifies nginx
# starts the request over, and the gate lets it through; anybody else gets the
# challenge that was asked for.  Covers:
#   - unsigned baseline still challenges
#   - a signature on a NON-challenged request is not looked at (= the dlvr.it
#     regression shape: feed fetchers must never see 404/500)
#   - a garbage signature meets the normal challenge (not 404/500)
#   - a valid signature passes through to the proxied content
#   - replaying the same nonce is rejected (anti-replay)
#   - the form ChatGPT signs in passes as well: a bare Signature-Agent string,
#     with the method and the encoded path covered
#   - the same with protect.inc at server scope, and for a page the site has a
#     script make
#   - good or bad, a signature gets nobody past what the site says itself: a
#     rule of its own in the server block, an `internal` location
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"

# By the config, not by what the daemon rendered: a render that leaves the
# feature out by mistake is what this scenario is here to find.
if grep -qE '^  rate_compose_mode: +never' "$DIR/docker/unmask/config.yml"; then
    log_skip "rate_compose_mode: never -- the daemon finds no nginx to ask the version of, and leaves Web Bot Auth out"
    exit 0
fi

WBA="$DIR/docker/wba"
SIGN_ARGS=(-seed "$WBA/signer-ed25519.seed" -kid "$(cat "$WBA/signer.kid")"
           -authority localhost -agent "https://nginx:9444/")

# sign [extra wbasign flags...] -> emits 3 "Header: value" lines on stdout.
sign() { go run "$DIR/lib/wbasign.go" "${SIGN_ARGS[@]}" "$@"; }

# code <ip> <path> [curl args...] -> HTTP status as a challenge-target UA.
code() {
    local ip="$1" path="$2"; shift 2
    curl -sk -A "$UA_CURL" -H "X-Forwarded-For: $ip" "$@" \
        -o /dev/null -w '%{http_code}' "${BASE_URL}${path}"
}

# ask <base url> <ip> <path> [curl args...] -> ST and BODY.  One request for
# both: a signature carries a single-use nonce, so a second one with the same
# headers is a replay (= case 5's subject).
ask() {
    local base="$1" ip="$2" path="$3" tmp; shift 3
    tmp=$(mktemp)
    ST=$(curl -sk -A "$UA_CURL" -H "X-Forwarded-For: $ip" "$@" -o "$tmp" -w '%{http_code}' "${base}${path}")
    BODY=$(cat "$tmp"); rm -f "$tmp"
}

# 1. Baseline: a challenge-target UA without a signature is challenged.
assert_eq 403 "$(code 203.0.113.41 /wba-test)" "unsigned challenge-target UA is challenged (403)"

# 2. A signature on a request that would NOT be challenged (browser UA) takes
#    the normal fast path untouched — nobody asks about it, no 404/500.
#    This is the dlvr.it regression shape (signed feed fetcher on a bypass).
garbage=(-H 'Signature-Input: sig1=("@authority");created=1;keyid="nosuch";tag="web-bot-auth"'
         -H 'Signature: sig1=:bm90aGluZw==:'
         -H 'Signature-Agent: sig1="https://nginx:9444/"')
st=$(curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: 203.0.113.42" "${garbage[@]}" \
    -o /dev/null -w '%{http_code}' "${BASE_URL}/")
assert_eq 200 "$st" "a signature on a non-challenged request changes nothing (200)"

# 3. A garbage signature on a challenged request meets the normal challenge —
#    the daemon answers with the page it was asked for; never 404/500.
assert_eq 403 "$(code 203.0.113.43 /wba-test "${garbage[@]}")" \
    "garbage signature meets the normal challenge (403, not 404/500)"

# 4. A valid signature passes: gate -> the challenge's address -> the daemon
#    verifies against the operator directory and sends nginx on -> the request
#    starts over and the gate lets it through -> the proxied content answers.
mapfile -t SIG < <(sign)
ask "$BASE_URL" 203.0.113.44 /wba-test -H "${SIG[0]}" -H "${SIG[1]}" -H "${SIG[2]}"
assert_eq 200 "$ST" "valid signature skips the challenge (200)"
assert_eq "[unmask e2e]" "${BODY%%$'\n'*}" "verified agent reaches the proxied content"

# 5. Anti-replay: the exact same signature (same nonce) is rejected on reuse.
#    (Case 4's body fetch already consumed a fresh signature once; here we pin
#    a nonce, use it, then use it AGAIN and expect the challenge.)
mapfile -t PIN < <(sign -nonce e2e-replay-nonce-34)
st=$(code 203.0.113.45 /wba-test -H "${PIN[0]}" -H "${PIN[1]}" -H "${PIN[2]}")
assert_eq 200 "$st" "pinned-nonce signature passes on first use (200)"
st=$(code 203.0.113.45 /wba-test -H "${PIN[0]}" -H "${PIN[1]}" -H "${PIN[2]}")
assert_eq 403 "$st" "replaying the same nonce is rejected (403)"

# 6. A fresh signature still passes after the replay rejection.
mapfile -t SIG2 < <(sign)
assert_eq 200 "$(code 203.0.113.46 /wba-test -H "${SIG2[0]}" -H "${SIG2[1]}" -H "${SIG2[2]}")" \
    "fresh nonce passes again after a replay rejection (200)"

# 7. A verified agent's query stays a query.  The request used to come back
#    with "?q=1&x=y" inside $uri: no location and no file matches that, so a
#    signed fetch of any address with a query went wrong.
mapfile -t SIG3 < <(sign)
ask "$BASE_URL" 203.0.113.47 '/wba-test?q=1&x=y' -H "${SIG3[0]}" -H "${SIG3[1]}" -H "${SIG3[2]}"
assert_eq 200 "$ST" "valid signature on an address with a query skips the challenge (200)"
assert_in "uri=/wba-test" "$BODY" "the verified agent's request comes back with its path as the path"
assert_in "args=q=1&x=y" "$BODY" "the verified agent's request comes back with its query as sent"

# 8. A signature walks no request out of an unprotected location.  /pub/ is not
#    protected and /fo-dir/ is.  "/pub/../fo-dir/" is /fo-dir/ to nginx, and a
#    client without a pass is challenged there -- with or without a signature
#    header.  The request once came back as the literal "/pub/../fo-dir/",
#    matched /pub/, and nginx served the protected index file to a client with
#    no pass and any Signature-Input at all.
assert_eq 200 "$(code 203.0.113.48 /pub/readme.txt)" "an unprotected location answers a client without a pass (200)"
assert_eq 200 "$(code 203.0.113.48 /pub/readme.txt "${garbage[@]}")" \
    "an unprotected location answers the same client with a garbage signature (200)"
assert_eq 403 "$(code 203.0.113.48 /pub/../fo-dir/ --path-as-is)" \
    "raw /pub/../fo-dir/ without a signature is challenged (403)"
ask "$BASE_URL" 203.0.113.48 /pub/../fo-dir/ --path-as-is "${garbage[@]}"
assert_eq 403 "$ST" "raw /pub/../fo-dir/ with a garbage signature is challenged (403, not the file)"
assert_not_in "unmask e2e index" "$BODY" "the protected file is not served to it"

# 9. The form ChatGPT signs in.  Signature-Agent is one bare string, not a
#    dictionary, and the signature covers the method and the path as sent.  The
#    daemon read the dictionary alone, and compared the path decoded: a request
#    signed like this was challenged with its operator on the allowlist.
ENCODED=/wba-test/%E8%A8%98%E4%BA%8B
mapfile -t BARE < <(sign -bare -path "$ENCODED")
ask "$BASE_URL" 203.0.113.52 "${ENCODED}?q=1" -H "${BARE[0]}" -H "${BARE[1]}" -H "${BARE[2]}"
assert_eq 200 "$ST" "a bare Signature-Agent with the encoded path covered skips the challenge (200)"
assert_in $'uri=/wba-test/\xe8\xa8\x98\xe4\xba\x8b' "$BODY" "its request comes back with the path it asked for"
assert_in "args=q=1" "$BODY" "its request comes back with its query"

# 10. The path it covers is bound: the same signature opens no other page.
mapfile -t BARE < <(sign -bare -path "$ENCODED")
st=$(code 203.0.113.53 /wba-test/other -H "${BARE[0]}" -H "${BARE[1]}" -H "${BARE[2]}")
assert_eq 403 "$st" "a signature for one page does not open another (403)"

# 11. protect.inc at server scope, as the README has it.
ask "$SRV_SCOPE_URL" 203.0.113.125 '/wba-srv?q=1' "${garbage[@]}"
assert_eq 403 "$ST" "server scope: a garbage signature is challenged (403)"
assert_in "probe=" "$BODY" "server scope: the answer is the challenge page"
mapfile -t SIG < <(sign)
ask "$SRV_SCOPE_URL" 203.0.113.126 '/wba-srv?q=1' -H "${SIG[0]}" -H "${SIG[1]}" -H "${SIG[2]}"
assert_eq 200 "$ST" "server scope: a valid signature skips the challenge (200)"
assert_in $'args=q=1\nuri=/wba-srv' "$BODY" "server scope: the request comes back as it was sent"

# 12. A page the site has a script make: the request comes to the gate a second
#     time, at the script's address, and the signature is good for one question.
ask "$SRV_SCOPE_URL" 203.0.113.127 '/app48/a?x=1' "${garbage[@]}"
assert_eq 403 "$ST" "a script's page: a garbage signature is challenged (403)"
mapfile -t SIG < <(sign)
ask "$SRV_SCOPE_URL" 203.0.113.128 '/app48/a?x=1' -H "${SIG[0]}" -H "${SIG[1]}" -H "${SIG[2]}"
assert_eq 200 "$ST" "a script's page: a valid signature skips the challenge (200)"
assert_in $'args=q=/app48/a&x=1\nuri=/front48' "$BODY" "a script's page: the script is told the address"

# 13. What the site says itself holds, whatever a request carries.  Any
#     Signature-Input at all was once a way past a rule between the two includes
#     and into an `internal` location.
none=()
for kind in none garbage valid; do
    if [ "$kind" = valid ]; then
        mapfile -t SIG < <(sign)
        valid=(-H "${SIG[0]}" -H "${SIG[1]}" -H "${SIG[2]}")
    fi
    declare -n hdr="$kind"
    ask "$SRV_SCOPE_URL" 203.0.113.129 /wba-srv -H 'X-E2E-Own-Rule: stop' "${hdr[@]}"
    assert_eq 403 "$ST" "the site's own rule, signature: $kind (403)"
    assert_eq "[unmask e2e own rule]" "$BODY" "the site's own rule answers, signature: $kind"
    ask "$SRV_SCOPE_URL" 203.0.113.130 /held48/x "${hdr[@]}"
    assert_eq 404 "$ST" "an internal location is not there, signature: $kind (404)"
    unset -n hdr
done

# 14. The question is nginx's to ask.  A client that writes it itself, at the
#     challenge's own address, gets the page.
mapfile -t SIG < <(sign)
ask "$BASE_URL" 203.0.113.131 /unmask/challenge/ -H 'X-Unmask-Credential: signed' \
    -H "${SIG[0]}" -H "${SIG[1]}" -H "${SIG[2]}"
assert_eq 403 "$ST" "a client's own X-Unmask-Credential goes no further (403)"
assert_in "probe=" "$BODY" "it is answered with the challenge page"

