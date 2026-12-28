#!/bin/bash
# 91: a trap that ends in a CAPTCHA is not opened by a proof-of-work pass.
#
# The hole this closes, reported from a production install under an SQL
# injection scan: any pass opened every trap that does not deny, a solved proof
# of work's included, and a request that says a browser sent it is not banned
# for the trip (nobody is to be banned for a link they were sent).  A client
# with one proof of work and two headers had the site's own answer to every
# injection it tried.  The trap was the one rule with a CAPTCHA behind it that
# left $unmask_needs_captcha_grade out (scenarios 56, 57 and 59 hold the
# others).
#
# What must NOT break: the same pass still opens the page without the
# injection, and a CAPTCHA solved at the address opens the trap, so that a
# visitor whose query looks like one gets on with one CAPTCHA.
#
# config.yml: every trap group is on, the section's action is unset (it
# inherits pow_then_captcha), and "^/pp-captcha-trap/" has captcha_only of its
# own (scenario 83).  The address is this scenario's own.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

IP=203.0.113.191
INJECTION="/?id=1+union+select+1"

WORK="$(mktemp -d)"
cleanup() { local rc=$?; rm -rf "$WORK"; [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ] && exit 1; exit "$rc"; }
trap cleanup EXIT

# get <path> <_bv, or ""> [curl args]: the status; the page is left in $WORK/body.
# A browser's User-Agent, which "/" lets through on its own.
get() {
    local path="$1" bv="$2"; shift 2
    curl -sk --max-time 10 -A "$UA_BROWSER" -H "X-Forwarded-For: $IP" ${bv:+-H "Cookie: _bv=$bv"} "$@" \
        -o "$WORK/body" -w '%{http_code}' "${BASE_URL}$path"
}
# marker <name>: the value the page carries after /*__<name>__*/.
marker() {
    grep -oE "/\\*__$1__\\*/\"[^\"]*\"" "$WORK/body" | head -1 | sed -E 's/.*"([^"]*)"$/\1/'
}
OPENED=(-H 'Sec-Fetch-Site: none' -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: document')

# A proof-of-work pass, solved the way challenge.js solves it.
get /unmask/challenge/ "" >/dev/null
seed=$(grep -oE '__POW_SEED__\*/"[0-9a-f]+' "$WORK/body" | grep -oE '[0-9a-f]{40}' | head -1)
issued=$(grep -oE '__ISSUED_AT__\*/[0-9]+' "$WORK/body" | grep -oE '[0-9]{6,}' | head -1)
diff=$(grep -oE '__POW_DIFFICULTY__\*/[0-9]+' "$WORK/body" | grep -oE '[0-9]+$' | head -1)
[ -n "$seed" ] && [ -n "$issued" ] || { log_fail "the challenge page carried no PoW seed"; exit 1; }
pow=$(python3 "$DIR/lib/powsolve.py" "$seed" "$issued" "${diff:-18}")
[ -n "$pow" ] || { log_fail "PoW solve produced no _bv"; exit 1; }

# 1. The pass is good: the curl UA, which "/" challenges, gets the page with it.
code=$(curl -sk --max-time 10 -A "$UA_CURL" -H "X-Forwarded-For: $IP" -H "Cookie: _bv=$pow" -o /dev/null -w '%{http_code}' "${BASE_URL}/")
assert_eq 200 "$code" "the proof-of-work pass opens a page that asks for one (200)" || exit 1

# 2. And it opens no trap, whatever the request says of itself.
assert_eq 403 "$(get "$INJECTION" "$pow")" "an SQL injection with a proof-of-work pass is challenged (403)"
assert_eq "honeypot pow_then_captcha" "$(marker CAPTCHA_FORCE) $(marker CHMODE)" "... for the trap, with a page that ends in a CAPTCHA"
assert_eq 403 "$(get "$INJECTION" "$pow" "${OPENED[@]}")" "... and so is one that says its user opened it (403)"
assert_eq 403 "$(get /wp-login.php "$pow" "${OPENED[@]}")" "a trap's path is challenged as well (403)"
assert_eq 403 "$(get /pp-captcha-trap/x "$pow" "${OPENED[@]}")" "and a trap with captcha_only of its own (403)"
assert_eq "honeypot captcha_only" "$(marker CAPTCHA_FORCE) $(marker CHMODE)" "... with that page"

# 3. A page's own script is refused with the address of a page to send its
# visitor to, where no trap matches.  That one ends in a CAPTCHA too: the
# visitor solved a proof of work there, and the script was refused again.
assert_eq 403 "$(get /pp-captcha-trap/x "$pow" -H 'Sec-Fetch-Site: same-origin' -H 'Sec-Fetch-Mode: cors' -H 'Sec-Fetch-Dest: empty')" "a page's script is refused there (403)"
url=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["challenge_url"])' <"$WORK/body")
get "$url" "$pow" >/dev/null
assert_eq pow_then_captcha "$(marker CHMODE)" "... with the address of a page that ends in a CAPTCHA"

# 4. The way on: one CAPTCHA, solved at the same address (scenario 04's flow).
pct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $IP")
[ -n "$pct" ] || { log_fail "the challenge page carried no ct"; exit 1; }
new=$(curl -sk --max-time 10 -A "$UA_BROWSER" -H "X-Forwarded-For: $IP" "${BASE_URL}/unmask/api/captcha/new?ct=$pct")
a=$(printf '%s' "$new" | grep -oE '"a":[0-9]+' | grep -oE '[0-9]+')
b=$(printf '%s' "$new" | grep -oE '"b":[0-9]+' | grep -oE '[0-9]+')
token=$(printf '%s' "$new" | grep -oE '"token":"[^"]+"' | sed -E 's/.*"token":"([^"]+)".*/\1/')
ct=$(printf '%s' "$new" | grep -oE '"ct":"[^"]+"' | sed -E 's/.*"ct":"([^"]+)".*/\1/')
[ -n "$a" ] && [ -n "$b" ] && [ -n "$token" ] || { log_fail "captcha new failed: $new"; exit 1; }
verify=$(curl -sk --max-time 10 -A "$UA_BROWSER" -H "X-Forwarded-For: $IP" -c "$WORK/jar" -H 'Content-Type: application/json' \
    -d "{\"iv\":2,\"dt\":3000,\"token\":\"$token\",\"answer\":\"$((a + b))\",\"ct\":\"$ct\",\"pow\":\"$(captcha_page_pow "$pct")\"}" \
    "${BASE_URL}/unmask/api/verify")
assert_in '"ok":1' "$verify" "the CAPTCHA is solved at the same address" || exit 1
solved=$(awk '$6 == "_bv" {print $7}' "$WORK/jar")
[ -n "$solved" ] || { log_fail "no _bv cookie was issued"; exit 1; }
assert_eq 200 "$(get "$INJECTION" "$solved")" "its pass opens the page the trap caught (200)"
assert_eq 200 "$(get "$INJECTION" "$solved~$pow")" "... with the proof-of-work pass behind it as well (200)"
