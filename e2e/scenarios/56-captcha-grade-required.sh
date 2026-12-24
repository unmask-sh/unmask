#!/bin/bash
# 56: a rule that ends in a CAPTCHA is not satisfied by a proof-of-work cookie.
#
# The hole this closes, observed on a production install: a crawler read the
# challenge page, solved the 16-bit proof-of-work in its own code -- never
# running challenge.js, which is why the load counter stayed at 1 for a week --
# minted the 4-segment cookie itself, and served itself a day's worth of
# traffic through a UA rule whose chain ends in a CAPTCHA.  Every request was a genuine
# pass on a valid cookie.  The cookie was simply not the one the rule asked for.
#
# What must NOT break: the same cookie on a UA with no such rule still passes,
# and a real CAPTCHA cookie passes everywhere.  And the two halves of the
# policy have to agree -- if the gate refuses a roamed credential while the
# challenge route keeps re-binding it, the client loops between them forever.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"

# UnmaskGradeProbe is pinned to captcha_only in the e2e config, so it carries
# the requirement; a browser UA carries none.  The cookie is solved under
# UA_CURL, which this install puts on pow_only -- a _bv binds to the address
# and the host, never to the UA, so presenting it under another name is
# exactly what a client holding a proof-of-work cookie "from somewhere else"
# looks like.  That is the production shape: the crawler minted its own.
UA_TARGET="Mozilla/5.0 (compatible; UnmaskGradeProbe/1.0)"
UA_SOLVE="$UA_CURL"
UA_PLAIN="$UA_BROWSER"
# Two addresses of one network (docker-compose.yml: the ASN stand-in).  With
# none on record the roaming ASN veto refuses every re-bind, and step 3 would
# find nothing re-bound whatever the grade says.
IP_A=203.0.113.56
IP_B=198.51.100.56

# A real proof-of-work cookie, solved the way challenge.js solves it.  Same
# helper shape as scenario 36 -- read the seed the page hands out, do the work,
# present the result.  This is exactly the path the production crawler used,
# minus the crawler.
solve_bv() {
    local ip="$1" ch seed issued diff
    ch=$(curl -sk -A "$UA_SOLVE" -H "X-Forwarded-For: $ip" "${BASE_URL}/unmask/challenge/")
    seed=$(printf '%s' "$ch" | grep -oE '__POW_SEED__\*/"[0-9a-f]+' | grep -oE '[0-9a-f]{40}' | head -1)
    issued=$(printf '%s' "$ch" | grep -oE '__ISSUED_AT__\*/[0-9]+' | grep -oE '[0-9]{6,}' | head -1)
    diff=$(printf '%s' "$ch" | grep -oE '__POW_DIFFICULTY__\*/[0-9]+' | grep -oE '[0-9]+$' | head -1)
    [ -n "$seed" ] && [ -n "$issued" ] || { echo ""; return; }
    python3 "$DIR/lib/powsolve.py" "$seed" "$issued" "${diff:-18}"
}

bv=$(solve_bv "$IP_A")
if [ -z "$bv" ]; then
    log_fail "PoW solve produced no _bv"
    exit 1
fi

# 1. The rule says CAPTCHA; a proof-of-work cookie does not satisfy it.
code=$(curl -sk -A "$UA_TARGET" -H "X-Forwarded-For: $IP_A" -H "Cookie: _bv=$bv" \
    -o /dev/null -w '%{http_code}' "${BASE_URL}/")
assert_eq 403 "$code" "a PoW cookie does not satisfy a captcha-chain rule"

# 2. The same cookie on a UA with no such rule is untouched.
code=$(curl -sk -A "$UA_PLAIN" -H "X-Forwarded-For: $IP_A" -H "Cookie: _bv=$bv" \
    -o /dev/null -w '%{http_code}' "${BASE_URL}/")
assert_eq 200 "$code" "the same cookie still passes where no rule asks for a CAPTCHA"

# 3. No loop: a pass roaming to a new address is not re-bound where the rule
#    says CAPTCHA -- the gate takes no re-bound entry there, so the visitor
#    would go round between the two until the hour's re-binds were gone and
#    meet the CAPTCHA all the same.  That holds for a proof-of-work and for a
#    CAPTCHA alike: the one solved at the old address is not the one the rule
#    asks for at the new one.
bvj_for() { # <ua> <_bv entry> -> the _bvj /api/bvj hands out for it at IP-A
    curl -sk -D - -o /dev/null -X POST -A "$1" -H "X-Forwarded-For: $IP_A" \
        -H "Cookie: _bv=$2" -H "Content-Type: application/json" "${BASE_URL}/unmask/api/bvj" \
        | sed -n 's/^[Ss]et-[Cc]ookie: _bvj=\([^;]*\).*/\1/p' | head -1
}
roam() { # <ua> <_bv> <_bvj> -> the headers "/" is answered with at IP-B
    curl -sk -A "$1" -H "X-Forwarded-For: $IP_B" -H "Cookie: _bv=$2; _bvj=$3" -D- -o /dev/null "${BASE_URL}/" 2>/dev/null
}
status_of() { printf '%s' "$1" | head -1 | grep -oE '[0-9]{3}' | head -1; }
not_rebound() { # <headers> <what>
    assert_eq 403 "$(status_of "$1")" "$2: the challenge (403)"
    if printf '%s' "$1" | grep -qiE '^(x-unmask-mode: rebind|set-cookie: _bv=)'; then
        log_fail "$2: the challenge route re-bound a credential the gate will refuse -- this is the loop"
    else
        log_pass "$2: not silently re-bound"
    fi
}

# 3a. The control: with no such rule the same solve is handed over.
bvj=$(bvj_for "$UA_SOLVE" "$bv")
[ -n "$bvj" ] || { log_fail "/api/bvj returned no _bvj for the proof-of-work"; exit 1; }
assert_eq 307 "$(status_of "$(roam "$UA_SOLVE" "$bv" "$bvj")")" "with no such rule the proof-of-work is re-bound at the new address (307)"

# 3b. Under the rule, the proof-of-work is not.
bvj=$(bvj_for "$UA_TARGET" "$bv")
[ -n "$bvj" ] || { log_fail "/api/bvj returned no _bvj for the proof-of-work under the rule's UA"; exit 1; }
not_rebound "$(roam "$UA_TARGET" "$bv" "$bvj")" "a proof-of-work, roaming under a captcha-chain rule"

# 3c. Nor is a CAPTCHA, solved at IP-A through the API.
solve_captcha() { # <client-ip> -> a CAPTCHA _bv entry for it, or nothing
    local ip="$1" pct new a b token ct jar
    pct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -A "$UA_TARGET" -H "X-Forwarded-For: $ip")
    [ -n "$pct" ] || return 0
    new=$(curl -sk -A "$UA_TARGET" -H "X-Forwarded-For: $ip" "${BASE_URL}/unmask/api/captcha/new?ct=$pct")
    a=$(printf '%s' "$new" | grep -oE '"a":[0-9]+' | grep -oE '[0-9]+')
    b=$(printf '%s' "$new" | grep -oE '"b":[0-9]+' | grep -oE '[0-9]+')
    token=$(printf '%s' "$new" | sed -nE 's/.*"token":"([^"]+)".*/\1/p')
    ct=$(printf '%s' "$new" | sed -nE 's/.*"ct":"([^"]+)".*/\1/p')
    [ -n "$a" ] && [ -n "$b" ] && [ -n "$token" ] || return 0
    jar=$(mktemp)
    curl -sk -A "$UA_TARGET" -H "X-Forwarded-For: $ip" -c "$jar" -H 'Content-Type: application/json' -o /dev/null \
        -d "{\"iv\":2,\"dt\":3000,\"token\":\"$token\",\"answer\":\"$((a + b))\",\"ct\":\"$ct\",\"pow\":\"$(captcha_page_pow "$pct")\"}" \
        "${BASE_URL}/unmask/api/verify"
    awk '$6 == "_bv" {print $7}' "$jar"
    rm -f "$jar"
}
bvc=$(solve_captcha "$IP_A")
[ -n "$bvc" ] || { log_fail "could not solve the CAPTCHA at IP-A"; exit 1; }
assert_eq 200 "$(curl -sk -A "$UA_TARGET" -H "X-Forwarded-For: $IP_A" -H "Cookie: _bv=$bvc" -o /dev/null -w '%{http_code}' "${BASE_URL}/")" \
    "a CAPTCHA satisfies the rule at the address it was solved at"
bvj=$(bvj_for "$UA_TARGET" "$bvc")
[ -n "$bvj" ] || { log_fail "/api/bvj returned no _bvj for the CAPTCHA"; exit 1; }
not_rebound "$(roam "$UA_TARGET" "$bvc" "$bvj")" "a CAPTCHA, roaming under a captcha-chain rule"

# 3d. And the challenge at the new address is what gets the visitor on.
bvc=$(solve_captcha "$IP_B")
assert_eq 200 "$(curl -sk -A "$UA_TARGET" -H "X-Forwarded-For: $IP_B" -H "Cookie: _bv=$bvc" -o /dev/null -w '%{http_code}' "${BASE_URL}/")" \
    "the CAPTCHA solved at the new address passes there"
