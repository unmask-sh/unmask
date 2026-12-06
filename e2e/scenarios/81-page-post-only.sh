#!/bin/bash
# 81: the challenge page's own endpoints take only what the page sends.
#
# /unmask/api/verify, /api/debug and /api/bvj refuse, through nginx as at the
# daemon, a body that is not named application/json (what another site's
# page can have a visitor's browser send without a preflight) and a request
# the browser says is cross-site.  And /api/verify takes its per-address
# answer budget only once the request's ct has checked out: more answers
# under no valid ct than the budget holds leave the address able to answer.
#
#   - text/plain to each of the three          -> 415
#   - no type at all to /api/bvj               -> 415
#   - JSON, Sec-Fetch-Site: cross-site         -> 403
#   - budget + 10 answers under a stale ct     -> 403 stale_challenge, never 429
#   - the page's own answer after them         -> 200 and a _bv
#
# The client addresses are this scenario's own (192.0.2.40-41); no other
# scenario bans or bypasses them.

set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

ck=$(mktemp)
# Chained to assert.sh's exit guard, which a trap of our own would replace.
trap 'rc=$?; rm -f "$ck"; (exit $rc); _e2e_exit_guard' EXIT
CLIENT_IP=192.0.2.40
OTHER_IP=192.0.2.41
# config.yml's challenge.debug_rate_limit_per_5min.
BUDGET=200

post() { # <ip> <path> <body> [curl args...] -> the status
    local ip=$1 path=$2 body=$3; shift 3
    curl -sk -o /dev/null -w '%{http_code}' -A "$UA_BROWSER" -H "X-Forwarded-For: $ip" \
        -X POST "$@" --data "$body" "${BASE_URL}/unmask/api/$path"
}

for p in verify debug bvj; do
    assert_eq 415 "$(post "$OTHER_IP" "$p" '{"phase":"load"}' -H 'Content-Type: text/plain;charset=UTF-8')" \
        "text/plain to /api/$p is refused (415)"
    assert_eq 403 "$(post "$OTHER_IP" "$p" '{"phase":"load"}' -H 'Content-Type: application/json' -H 'Sec-Fetch-Site: cross-site')" \
        "a cross-site JSON post to /api/$p is refused (403)"
done
assert_eq 415 "$(curl -sk -o /dev/null -w '%{http_code}' -A "$UA_BROWSER" -H "X-Forwarded-For: $OTHER_IP" \
    -X POST "${BASE_URL}/unmask/api/bvj")" "a post with no type to /api/bvj is refused (415)"

# A page of our own, then more answers under a ct that is not its own than
# the budget holds.
pct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $CLIENT_IP")
[ -n "$pct" ] || { log_fail "the challenge page carried no ct"; exit 1; }
stale=0 limited=0
for _ in $(seq 1 $((BUDGET + 10))); do
    code=$(post "$CLIENT_IP" verify '{"token":"t","answer":"3","ct":"not-a-page","iv":2,"dt":3000}' -H 'Content-Type: application/json')
    case "$code" in
        403) stale=$((stale+1)) ;;
        429) limited=$((limited+1)) ;;
    esac
done
assert_eq "$((BUDGET + 10))" "$stale" "every answer under no valid ct was refused as stale (403)"
assert_eq 0 "$limited" "none of them spent the address's budget (no 429)"

# The page's own answer is still taken.
new=$(curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: $CLIENT_IP" "${BASE_URL}/unmask/api/captcha/new?ct=$pct")
a=$(echo "$new" | grep -oE '"a":[0-9]+' | grep -oE '[0-9]+')
b=$(echo "$new" | grep -oE '"b":[0-9]+' | grep -oE '[0-9]+')
token=$(echo "$new" | grep -oE '"token":"[^"]+"' | sed -E 's/.*"token":"([^"]+)".*/\1/')
ct=$(echo "$new" | grep -oE '"ct":"[^"]+"' | sed -E 's/.*"ct":"([^"]+)".*/\1/')
[ -n "$a" ] && [ -n "$b" ] && [ -n "$token" ] || { log_fail "captcha new failed: $new"; exit 1; }
verify=$(curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: $CLIENT_IP" -c "$ck" \
    -H 'Content-Type: application/json; charset=utf-8' \
    -d "{\"iv\":2,\"dt\":3000,\"token\":\"$token\",\"answer\":\"$((a + b))\",\"ct\":\"$ct\",\"pow\":\"$(captcha_page_pow "$pct")\"}" \
    "${BASE_URL}/unmask/api/verify")
assert_in '"ok":1' "$verify" "the page's own answer after them is taken" || exit 1
grep -q '_bv' "$ck" && log_pass "and it issued a _bv" || log_fail "no _bv was issued: $(cat "$ck")"
