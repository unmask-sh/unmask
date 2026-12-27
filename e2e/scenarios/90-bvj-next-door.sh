#!/bin/bash
# 90: a visitor behind a proxy that gives each connection an exit of its own
# (the web filter of a school).  The challenge page goes to one address of its
# pool, the page's call for the roaming credential (/unmask/api/bvj) comes from
# a second, and the page is asked for again from a third.
#
# The pass is good at the first alone, and the call was refused from anywhere
# else: no credential, no rebind, and the challenge solved and served again,
# once a second, for as long as the visitor looked on.  The call now names the
# seed it solved for, a MAC over the address the page went to, and is given the
# credential from a neighbour of that address (the same /24) as well.  The
# rebind does the rest, and the native plugin has the last word on what comes
# out of it.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"

# The three exits are on one network (UNMASK_TEST_GEO_OVERRIDE), IP_FAR too: it
# is the /24 that tells it apart.
IP_PAGE=198.51.100.129
IP_CALL=198.51.100.130
IP_AGAIN=198.51.100.131
IP_FAR=203.0.113.41
PATH_NORMAL="/"

# 1. The page goes to IP_PAGE and is solved there.
ch=$(curl -sk -A "$UA_CURL" -H "X-Forwarded-For: $IP_PAGE" "${BASE_URL}/unmask/challenge/")
seed=$(printf '%s' "$ch" | grep -oE '__POW_SEED__\*/"[0-9a-f]+' | grep -oE '[0-9a-f]{40}' | head -1)
issued=$(printf '%s' "$ch" | grep -oE '__ISSUED_AT__\*/[0-9]+' | grep -oE '[0-9]{6,}' | head -1)
diff=$(printf '%s' "$ch" | grep -oE '__POW_DIFFICULTY__\*/[0-9]+' | grep -oE '[0-9]+$' | head -1)
[ -n "$seed" ] && [ -n "$issued" ] || { log_fail "the challenge page names no seed"; exit 1; }
bv=$(python3 "$DIR/lib/powsolve.py" "$seed" "$issued" "${diff:-18}")
[ -n "$bv" ] || { log_fail "the proof of work gave no _bv"; exit 1; }

# call <ip> <body> -> status, and the credential if there is one
call() {
    curl -sk -D - -o /dev/null -X POST -A "$UA_CURL" -H "X-Forwarded-For: $1" -H "Cookie: _bv=$bv" \
        -H "Content-Type: application/json" --data "$2" "${BASE_URL}/unmask/api/bvj" |
        awk 'NR==1 { s=$2 } tolower($1)=="set-cookie:" && $2 ~ /^_bvj=/ { sub(/^_bvj=/, "", $2); sub(/;.*/, "", $2); c=$2 } END { print s, c }'
}

# 2. From next door: refused without the seed, as a page of before sends it, and
#    with one of nobody's; from another /24 with the right one too.
assert_eq "403 " "$(call "$IP_CALL" '{}')" "a call from next door that names no seed is refused"
assert_eq "403 " "$(call "$IP_CALL" "{\"seed\":\"$(printf '%040d' 0)\"}")" "so is one with a seed of nobody's"
assert_eq "403 " "$(call "$IP_FAR" "{\"seed\":\"$seed\"}")" "and one from another /24, with the right one too"
got=$(call "$IP_CALL" "{\"seed\":\"$seed\"}")
bvj="${got#200 }"
[ "$got" != "$bvj" ] && [ -n "$bvj" ] || { log_fail "the page's own call from next door: $got, want 200 and a _bvj"; exit 1; }
log_pass "the page's own call from next door is given the credential"

# 3. The page again, from a third address: handed over, and the plugin takes it.
resp=$(curl -sk -D - -o /dev/null -A "$UA_CURL" -H "X-Forwarded-For: $IP_AGAIN" -H "Cookie: _bv=$bv; _bvj=$bvj" "${BASE_URL}${PATH_NORMAL}")
assert_eq 307 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" "the page asked for from the third address is sent there again (307)"
new=$(printf '%s' "$resp" | sed -n 's/^[Ss]et-[Cc]ookie: _bv=\([^;]*\).*/\1/p' | head -1)
assert_eq 200 "$(curl -sk -A "$UA_CURL" -H "X-Forwarded-For: $IP_AGAIN" -H "Cookie: _bv=$new; _bvj=$bvj" \
    -o /dev/null -w '%{http_code}' "${BASE_URL}${PATH_NORMAL}")" "and shown (200), with no second challenge"
