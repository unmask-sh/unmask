#!/bin/bash
# 34: Web Bot Auth (RFC 9421) end-to-end in native mode.
#
# A signed agent's request detours through server.inc's /_unmask/_signed_route
# (gated on "signed AND would-be-challenged"), the admin daemon verifies the
# ed25519 signature against the operator's JWK directory (served by the fake
# operator vhost https://nginx:9444/ inside the compose network, fixtures in
# e2e/docker/wba/), and a verified agent skips the challenge while everything
# else degrades to the normal flow.  Covers:
#   - unsigned baseline still challenges
#   - a signature on a NON-challenged request causes no detour (= the
#     dlvr.it regression shape: feed fetchers must never see 404/500)
#   - a garbage signature degrades to the normal challenge (not 404/500)
#   - a valid signature passes through to the proxied content
#   - replaying the same nonce is rejected (anti-replay)
#   - the form ChatGPT signs in passes as well: a bare Signature-Agent string,
#     with the method and the encoded path covered
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"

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

# 1. Baseline: a challenge-target UA without a signature is challenged.
assert_eq 403 "$(code 203.0.113.41 /wba-test)" "unsigned challenge-target UA is challenged (403)"

# 2. A signature on a request that would NOT be challenged (browser UA) takes
#    the normal fast path untouched — no signed-route detour, no 404/500.
#    This is the dlvr.it regression shape (signed feed fetcher on a bypass).
garbage=(-H 'Signature-Input: sig1=("@authority");created=1;keyid="nosuch";tag="web-bot-auth"'
         -H 'Signature: sig1=:bm90aGluZw==:'
         -H 'Signature-Agent: sig1="https://nginx:9444/"')
st=$(curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: 203.0.113.42" "${garbage[@]}" \
    -o /dev/null -w '%{http_code}' "${BASE_URL}/")
assert_eq 200 "$st" "signature on a non-challenged request causes no detour (200)"

# 3. A garbage signature on a challenged request degrades to the normal
#    challenge — the daemon rejects, nginx falls back; never 404/500.
assert_eq 403 "$(code 203.0.113.43 /wba-test "${garbage[@]}")" \
    "garbage signature degrades to the normal challenge (403, not 404/500)"

# 4. A valid signature passes: gate -> auth_request -> daemon verifies against
#    the operator directory -> pass -> re-entry skips the challenge -> the
#    proxied content answers.  ONE request for status + body: each signature
#    carries a single-use nonce, so a second curl with the same headers would
#    be a replay (= case 5's subject) and get challenged.
mapfile -t SIG < <(sign)
tmp=$(mktemp)
st=$(curl -sk -A "$UA_CURL" -H "X-Forwarded-For: 203.0.113.44" \
    -H "${SIG[0]}" -H "${SIG[1]}" -H "${SIG[2]}" \
    -o "$tmp" -w '%{http_code}' "${BASE_URL}/wba-test")
body=$(head -1 "$tmp"); rm -f "$tmp"
assert_eq 200 "$st" "valid signature skips the challenge (200)"
assert_eq "[unmask e2e]" "$body" "verified agent reaches the proxied content"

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

# 7. A verified agent's query stays a query.  The detour used to carry the
#    request line as sent and come back with "?q=1&x=y" inside $uri: no
#    location and no file matches that, so a signed fetch of any address
#    with a query went wrong.  It carries $uri now, and $args stays where it is.
mapfile -t SIG3 < <(sign)
tmp=$(mktemp)
st=$(curl -sk -A "$UA_CURL" -H "X-Forwarded-For: 203.0.113.47" \
    -H "${SIG3[0]}" -H "${SIG3[1]}" -H "${SIG3[2]}" \
    -o "$tmp" -w '%{http_code}' "${BASE_URL}/wba-test?q=1&x=y")
body=$(cat "$tmp"); rm -f "$tmp"
assert_eq 200 "$st" "valid signature on an address with a query skips the challenge (200)"
assert_in "uri=/wba-test" "$body" "the verified agent's request comes back with its path as the path"
assert_in "args=q=1&x=y" "$body" "the verified agent's request comes back with its query as sent"

# 8. The detour cannot be walked out of an unprotected location.  /pub/ is not
#    protected and /fo-dir/ is.  "/pub/../fo-dir/" is /fo-dir/ to nginx, and a
#    client without a pass is challenged there -- with or without a signature
#    header.  Carried as sent, the request came back from the detour as the
#    literal "/pub/../fo-dir/", matched /pub/, and nginx served the protected
#    index file to a client with no pass and any Signature-Input at all.
assert_eq 200 "$(code 203.0.113.48 /pub/readme.txt)" "an unprotected location answers a client without a pass (200)"
assert_eq 200 "$(code 203.0.113.48 /pub/readme.txt "${garbage[@]}")" \
    "an unprotected location answers the same client with a garbage signature (200)"
assert_eq 403 "$(code 203.0.113.48 /pub/../fo-dir/ --path-as-is)" \
    "raw /pub/../fo-dir/ without a signature is challenged (403)"
tmp=$(mktemp)
st=$(curl -sk --path-as-is -A "$UA_CURL" -H "X-Forwarded-For: 203.0.113.48" "${garbage[@]}" \
    -o "$tmp" -w '%{http_code}' "${BASE_URL}/pub/../fo-dir/")
body=$(cat "$tmp"); rm -f "$tmp"
assert_eq 403 "$st" "raw /pub/../fo-dir/ with a garbage signature is challenged (403, not the file)"
if printf '%s' "$body" | grep -q 'unmask e2e index'; then
    log_fail "the protected index file was served through the detour to a client with no pass"
else
    log_pass "the protected file is not served through the detour"
fi

# 9. The form ChatGPT signs in.  Signature-Agent is one bare string, not a
#    dictionary, and the signature covers the method and the path as sent.  The
#    daemon read the dictionary alone, and compared the path decoded: a request
#    signed like this was challenged with its operator on the allowlist.
ENCODED=/wba-test/%E8%A8%98%E4%BA%8B
mapfile -t BARE < <(sign -bare -path "$ENCODED")
tmp=$(mktemp)
st=$(curl -sk -A "$UA_CURL" -H "X-Forwarded-For: 203.0.113.52" \
    -H "${BARE[0]}" -H "${BARE[1]}" -H "${BARE[2]}" \
    -o "$tmp" -w '%{http_code}' "${BASE_URL}${ENCODED}?q=1")
body=$(cat "$tmp"); rm -f "$tmp"
assert_eq 200 "$st" "a bare Signature-Agent with the encoded path covered skips the challenge (200)"
assert_in $'uri=/wba-test/\xe8\xa8\x98\xe4\xba\x8b' "$body" "its request comes back with the path it asked for"
assert_in "args=q=1" "$body" "its request comes back with its query"

# 10. The path it covers is bound: the same signature opens no other page.
mapfile -t BARE < <(sign -bare -path "$ENCODED")
st=$(code 203.0.113.53 /wba-test/other -H "${BARE[0]}" -H "${BARE[1]}" -H "${BARE[2]}")
assert_eq 403 "$st" "a signature for one page does not open another (403)"

