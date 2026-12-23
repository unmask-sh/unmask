#!/bin/bash
# 81: the challenge page's own endpoints take only what the page sends.
#
# /unmask/api/verify, /api/debug and /api/bvj refuse, through nginx as at the
# daemon, a body that is not named application/json (what another site's
# page can have a visitor's browser send without a preflight) and a request
# the browser says is cross-site.  And /api/verify takes its per-address
# answer budget only once the request's ct has checked out: answers under no
# valid ct do not spend it.  They have a count of their own, to the same
# number: past it the answer's and the question's endpoints answer such a
# call from the address 429 until the window is over, and one under a page's
# own ct as before -- and what another site's page can have a browser send is
# not in that count.
#
#   - text/plain to each of the three          -> 415
#   - no type at all to /api/bvj               -> 415
#   - JSON, Sec-Fetch-Site: cross-site         -> 403
#   - budget - 1 answers under a stale ct      -> 403 stale_challenge, never 429
#   - the page's own answer after them         -> 200 and a _bv
#   - budget + 10 cross-site posts, and as many GETs and HEADs for a question
#     under no token (an image on anyone's page), then a page's question -> 200
#   - budget answers under a stale ct from a third address -> 403 each, then
#     429 for an answer and for a question under no page's ct, and 200 for a
#     page's own question
#   - a fourth address meanwhile               -> its question is answered
#
# The client addresses are this scenario's own (192.0.2.40-44); no other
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
# The per-address limit: the daemon's own default.  This stack's config.yml
# sets none where the daemon reads one (challenge.default).
BUDGET=20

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

STALE='{"token":"t","answer":"3","ct":"not-a-page","iv":2,"dt":3000}'
# stale_answers <ip> <n>: n answers under a ct that is no page's; sets
# $stale (403s) and $limited (429s).
stale_answers() {
    local ip=$1 n=$2 code
    stale=0 limited=0
    for _ in $(seq 1 "$n"); do
        code=$(post "$ip" verify "$STALE" -H 'Content-Type: application/json')
        case "$code" in
            403) stale=$((stale+1)) ;;
            429) limited=$((limited+1)) ;;
        esac
    done
}
question() { # <ip> <ct> -> the status of a question asked under ct
    curl -sk -o /dev/null -w '%{http_code}' -A "$UA_BROWSER" -H "X-Forwarded-For: $1" "${BASE_URL}/unmask/api/captcha/new?ct=$2"
}

# A page of our own, then answers under a ct that is not its own: one short
# of the number the refusals are counted to.
pct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $CLIENT_IP")
[ -n "$pct" ] || { log_fail "the challenge page carried no ct"; exit 1; }
stale_answers "$CLIENT_IP" $((BUDGET - 1))
assert_eq "$((BUDGET - 1))" "$stale" "every answer under no valid ct was refused as stale (403)"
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

# What another site's page can have a browser send is in no count: more of
# them than the number, and the address's page is answered its question.
XSITE_IP=192.0.2.42
xct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $XSITE_IP")
[ -n "$xct" ] || { log_fail "the challenge page carried no ct"; exit 1; }
# Nor is a question asked under no token, however the request looks: a GET
# is what an image on anyone's page has a browser send, and an older browser
# says nothing of where such a request came from.
refused_questions=0
for _ in $(seq 1 $((BUDGET + 10))); do
    post "$XSITE_IP" verify "$STALE" -H 'Content-Type: application/json' -H 'Sec-Fetch-Site: cross-site' >/dev/null
    [ "$(question "$XSITE_IP" not-a-page)" = 403 ] && refused_questions=$((refused_questions+1))
    curl -sk -o /dev/null -I -A "$UA_BROWSER" -H "X-Forwarded-For: $XSITE_IP" "${BASE_URL}/unmask/api/captcha/new?ct=not-a-page"
done
assert_eq "$((BUDGET + 10))" "$refused_questions" "every question under no token was refused as stale (403), none limited"
assert_eq 200 "$(question "$XSITE_IP" "$xct")" "cross-site posts and questions under no token, past the number, leave the address its question"

# The refusals' own count: at the number, the answer's and the question's
# endpoints answer the next one they refuse 429, and a page's own question as
# before: the address may be an office's.  The count is one five-minute
# window's for every address, so a burst that straddles the window's end is
# sent once more (the second cannot straddle another).
BRAKED_IP=192.0.2.43
FREE_IP=192.0.2.44
bct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $BRAKED_IP")
fct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $FREE_IP")
[ -n "$bct" ] && [ -n "$fct" ] || { log_fail "the challenge page carried no ct"; exit 1; }
braked=""
for attempt in 1 2; do
    stale_answers "$BRAKED_IP" "$BUDGET"
    braked=$(post "$BRAKED_IP" verify "$STALE" -H 'Content-Type: application/json')
    [ "$braked" = 429 ] && break
    log_note "attempt $attempt: $stale refused, $limited limited, the next answered $braked"
done
assert_eq 429 "$braked" "past the number of refused answers, a stale answer is answered 429"
assert_eq 429 "$(question "$BRAKED_IP" not-a-page)" "and so is a question under no page's ct"
assert_eq 200 "$(question "$BRAKED_IP" "$bct")" "the question of a page the address did load is answered"
assert_eq 200 "$(question "$FREE_IP" "$fct")" "another address is answered its question as before"
