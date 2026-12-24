#!/bin/bash
# 36: silent roaming rebind (_bvj).  A client that solved the PoW on IP-A and
# fetched its _bvj credential gets its _bv silently re-bound when it reappears
# from a new IP (= a 5G cell handoff) instead of being re-challenged: the
# challenge route sends the browser to the same URL again (307, X-Unmask-Mode:
# rebind) with a fresh per-IP _bv entry, no PoW.
#
# Why a curl UA on a normal path: rebind only fires on forceReason="none" (the
# plain default-challenge path), NOT on a forced challenge (honeypot / ja4_bot /
# protected / rate-limit) -- a deliberate challenge must never be rebound away.
# In this e2e config global known/unknown_ua_action=pass, so a browser UA on "/"
# passes outright; a challenge_target UA (curl) on "/" is the only way to make a
# plain forceReason="none" challenge happen.  /wp-login.php would be a honeypot
# (forceReason="honeypot") and would correctly NOT rebind.
#
# Gates exercised end-to-end:
#   - the rebound entry is kind="rebind" and must verify in the NATIVE C plugin
#     (= free-form kind segment, cross-language HMAC)
#   - a different UA must NOT rebind (fingerprint gate) -- still a curl variant
#     so the challenge fires, but a different fingerprint than the solver's
#   - a picture and a fetch of an open page are handed over like the page, and
#     all of them, from one address, count as one rebind
#   - the per-lineage hourly cap refuses the 5th address (this config: 4/h)
#   - /api/bvj refuses to seed a fresh lineage off a kind="rebind" entry
#     (= the budget-refill recursion stays closed)
#
# The override now puts every IP here on ASN 64500 (one carrier), so the ASN
# veto is ACTIVE but always passes (solve + roam share the AS); scenario 41
# covers the cross-ASN refusal.  RebindAllow unit tests cover the cap math.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"

# UA_CURL is a challenge_target (blacklisted) UA, so "/" challenges with
# forceReason=none.  UA_OTHER is also a curl variant (still challenged) but a
# different fingerprint than the solver, to exercise the rebind UA gate.
UA_SOLVER="$UA_CURL"
UA_OTHER="curl/7.50-mismatch"
PATH_NORMAL="/"

IP_A=203.0.113.30
IP_B=198.51.100.31
IP_C=198.51.100.32
IP_D=198.51.100.33
IP_E=198.51.100.34
IP_F=198.51.100.35

# solve_bv <client-ip> -> echoes a freshly solved PoW _bv entry bound to that IP.
solve_bv() {
    local ip="$1" ch seed issued diff
    ch=$(curl -sk -A "$UA_SOLVER" -H "X-Forwarded-For: $ip" "${BASE_URL}/unmask/challenge/")
    seed=$(printf '%s' "$ch" | grep -oE '__POW_SEED__\*/"[0-9a-f]+' | grep -oE '[0-9a-f]{40}' | head -1)
    issued=$(printf '%s' "$ch" | grep -oE '__ISSUED_AT__\*/[0-9]+' | grep -oE '[0-9]{6,}' | head -1)
    diff=$(printf '%s' "$ch" | grep -oE '__POW_DIFFICULTY__\*/[0-9]+' | grep -oE '[0-9]+$' | head -1)
    [ -n "$seed" ] && [ -n "$issued" ] || { echo ""; return; }
    python3 "$DIR/lib/powsolve.py" "$seed" "$issued" "${diff:-18}"
}

# 1. Solve on IP-A, then fetch the rebind credential the way challenge.js does
#    (POST /unmask/api/bvj with the fresh _bv attached).
bvA=$(solve_bv "$IP_A")
[ -n "$bvA" ] || { log_fail "PoW solve on IP-A produced no _bv"; exit 1; }

hdrs=$(curl -sk -D - -o /dev/null -X POST -A "$UA_SOLVER" -H "X-Forwarded-For: $IP_A" \
    -H "Cookie: _bv=$bvA" -H "Content-Type: application/json" "${BASE_URL}/unmask/api/bvj")
bvj=$(printf '%s' "$hdrs" | sed -n 's/^[Ss]et-[Cc]ookie: _bvj=\([^;]*\).*/\1/p' | head -1)
[ -n "$bvj" ] || { log_fail "/api/bvj returned no _bvj cookie"; exit 1; }
log "IP-A _bvj=$bvj"

# 1b. Without a valid _bv the endpoint must refuse.
assert_eq 403 "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -A "$UA_SOLVER" \
    -H "X-Forwarded-For: $IP_A" -H "Content-Type: application/json" "${BASE_URL}/unmask/api/bvj")" \
    "/api/bvj without a valid _bv is refused (403)"

# rebind_resp <ip> <ua> -> dumps headers of a forceReason=none challenged GET
# carrying the stale _bv + the _bvj (= what a roaming client presents from a new
# network).
rebind_resp() {
    curl -sk -D - -o /dev/null -A "$2" -H "X-Forwarded-For: $1" \
        -H "Cookie: _bv=$bvA; _bvj=$bvj" "${BASE_URL}${PATH_NORMAL}"
}

# 2. From IP-B the stale _bv fails plugin verification, but the _bvj rebinds:
#    a 307 to the same URL + a fresh _bv entry, no PoW.
resp=$(rebind_resp "$IP_B" "$UA_SOLVER")
assert_eq 307 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" \
    "roaming to IP-B is sent to the same URL again (307)"
assert_eq "$PATH_NORMAL" "$(printf '%s' "$resp" | sed -n 's/^[Ll]ocation: *//p' | tr -d '\r' | head -1)" \
    "the 307 names the URL that was asked for"
printf '%s' "$resp" | grep -qi '^x-unmask-mode: rebind' \
    && log_pass "the 307 carries X-Unmask-Mode: rebind" \
    || log_fail "X-Unmask-Mode: rebind header missing"
bvB=$(printf '%s' "$resp" | sed -n 's/^[Ss]et-[Cc]ookie: _bv=\([^;]*\).*/\1/p' | head -1)
[ -n "$bvB" ] || { log_fail "rebind set no fresh _bv"; exit 1; }
entryB="${bvB%%~*}"
case "$entryB" in
    *.rebind) log_pass "fresh entry is kind=rebind ($entryB)";;
    *) log_fail "expected a kind=rebind entry, got: $entryB";;
esac

# 3. The rebound entry must pass the NATIVE plugin from IP-B (= the C side
#    accepts the free-form kind segment; this is the cross-language proof).
#    A passing _bv short-circuits before the challenge target check, so the
#    backend answers 200 even for the curl UA.
assert_eq 200 "$(curl -sk -A "$UA_SOLVER" -H "X-Forwarded-For: $IP_B" \
    -H "Cookie: _bv=$bvB" -o /dev/null -w '%{http_code}' "${BASE_URL}${PATH_NORMAL}")" \
    "rebound kind=rebind entry passes the native plugin from IP-B (200)"

# 3b. A page left open on IP-A asks from IP-B for a picture and by a fetch,
#     both still with the old cookie: each is handed over in place.  They used
#     to get a 403 until the visitor opened a page anew.  Six of them and the
#     page of step 2 are one change of address: counted one by one they would
#     be over the hour's four, and step 6 still has the other three.  (Not
#     more than six: this config's rate limit takes eleven from one address.)
part_resp() { # <path> <Sec-Fetch-Dest> <Sec-Fetch-Mode>
    curl -sk -D - -o /dev/null -A "$UA_SOLVER" -H "X-Forwarded-For: $IP_B" \
        -H "Cookie: _bv=$bvA; _bvj=$bvj" -H "Sec-Fetch-Dest: $2" -H "Sec-Fetch-Mode: $3" \
        -H 'Accept: */*' "${BASE_URL}$1"
}
handed=0
for i in 1 2 3; do
    for kind in "/img/$i.png image no-cors" "/api/items?page=$i empty cors"; do
        # shellcheck disable=SC2086 # three words, on purpose
        resp=$(part_resp $kind)
        printf '%s' "$resp" | head -1 | grep -q ' 307' \
            && printf '%s' "$resp" | tr -d '\r' | grep -qix "location: ${kind%% *}" \
            && printf '%s' "$resp" | grep -qi '^set-cookie: _bv=[^;]*\.rebind' \
            && handed=$((handed+1))
    done
done
assert_eq 6 "$handed" "six parts of an open page are sent again, each to its own URL, with the re-bound cookie"
#     A WebSocket handshake follows no redirect, so it is not offered one.
resp=$(curl -sk -D - -o /dev/null -A "$UA_SOLVER" -H "X-Forwarded-For: $IP_B" -H "Cookie: _bv=$bvA; _bvj=$bvj" \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "${BASE_URL}/live")
assert_eq 403 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" \
    "a WebSocket handshake with the old cookie is refused, not redirected (403)"

# 4. A different UA must NOT rebind (fingerprint gate).  UA_OTHER is still a curl
#    variant so the challenge fires, but its fingerprint != the solver's, so
#    rebind is refused and the real challenge is served (403, no rebind marker).
resp=$(rebind_resp "$IP_C" "$UA_OTHER")
assert_eq 403 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" \
    "a different UA is challenged, not rebound (403)"
printf '%s' "$resp" | grep -qi '^x-unmask-mode: rebind' \
    && log_fail "UA-mismatch request must not carry the rebind marker" \
    || log_pass "UA mismatch refused the rebind"

# 5. /api/bvj must refuse to mint a fresh lineage off the REBOUND entry
#    (only a real solve buys a fresh rebind budget).
body=$(curl -sk -X POST -A "$UA_SOLVER" -H "X-Forwarded-For: $IP_B" \
    -H "Cookie: _bv=$entryB" -H "Content-Type: application/json" "${BASE_URL}/unmask/api/bvj")
printf '%s' "$body" | grep -q 'rebound_entry' \
    && log_pass "/api/bvj refuses a fresh lineage off a rebound entry" \
    || log_fail "expected skip=rebound_entry, got: $body"

# 6. Hourly cap: IP-B consumed slot 1 (steps 2 and 3b); IPs C-E consume 2-4; the 5th
#    distinct rebind is refused (the e2e config pins max_rebinds_per_hour=4;
#    the shipped default is 10, which five fixture addresses cannot reach).  The UA gate
#    in step 4 refused before charging, so IP-C still has its slot here.
for ip in "$IP_C" "$IP_D" "$IP_E"; do
    resp=$(rebind_resp "$ip" "$UA_SOLVER")
    printf '%s' "$resp" | grep -qi '^x-unmask-mode: rebind' \
        && log_pass "rebind within the hourly window ($ip)" \
        || log_fail "expected a rebind for $ip within the window"
done
resp=$(rebind_resp "$IP_F" "$UA_SOLVER")
printf '%s' "$resp" | grep -qi '^x-unmask-mode: rebind' \
    && log_fail "5th rebind in the window must be refused (cap)" \
    || log_pass "5th rebind refused by the per-lineage hourly cap"
assert_eq 403 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" \
    "capped client falls back to the real challenge (403)"

# 7. The plugin must call a re-bound pass what it is.
#
#    Both wires used to read the cookie's SHAPE: three segments meant CAPTCHA,
#    four meant PoW, and a re-bound entry has three -- so every request passing
#    on a roamed credential was filed as a CAPTCHA pass.  On a production
#    install that made a crawler passing entirely by re-binding look like a
#    steady trickle of CAPTCHA traffic while the proof-of-work counters it
#    never touched read zero.  The kind is signed into the cookie; this asserts
#    the plugin reads it.
#
#    Asserted on the access-log line rather than on the admin's counters: the
#    counters are flushed on a 60s tick, so reading them proves the plugin's
#    output only after a wait longer than this whole suite.  The log line IS
#    the plugin's output, and the aggregation from it is covered by unit tests.
COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
MARK_PATH="/rebind-kind-probe-$$"
curl -sk -A "$UA_SOLVER" -H "X-Forwarded-For: $IP_B" -H "Cookie: _bv=$bvB" \
    -o /dev/null "${BASE_URL}${MARK_PATH}"
logline=$(docker compose -f "$COMPOSE" exec -T nginx \
    sh -c "grep -h -- '$MARK_PATH' /var/log/nginx/unmask-decisions.log 2>/dev/null | tail -1" 2>/dev/null | tr -d '\r')
if [ -z "$logline" ]; then
    log_skip "rebind kind check: the probe request left no access-log line"
else
    case "$logline" in
        *bv_kind=rebind*) log_pass "the plugin reports bv_kind=rebind for a re-bound pass";;
        *bv_kind=captcha*) log_fail "a re-bound pass is being reported as bv_kind=captcha (the shape-based reading is back): $logline";;
        *) log_fail "expected bv_kind=rebind, got: $logline";;
    esac
fi
