#!/bin/bash
# 88: "deny" as the action of a trap, of the Operating mode and of the
# stale-browser tier refuses the request -- with a 403, for a client that
# holds a valid pass cookie too.
#
# The bug this pins down: all three used to lead to the challenge.  Its page
# knew no "deny" and ran the proof of work, whoever solved that was let in, and
# with a pass already in hand none of the three was looked at.  So "deny" was
# weaker than "CAPTCHA only".  nginx refuses at its gate now (protect.inc,
# $unmask_refused), ahead of the pass, and the daemon answers with the block
# page (serveRefused).
#
#   1. A trap whose row says deny (config.yml: "^/deny-trap/"), with and
#      without a pass -> the block page.  The same pass opens "/", so it is
#      a good one; and a trap that names no action is still a challenge.
#   2. The Operating mode at deny for known browsers, the stale-browser tier at
#      deny: both switched on in config.yml (daemon restart, nginx reload) --
#      a fresh browser with the pass is refused by the first, an outdated one by
#      either, a crawler by neither, a bypass address by neither, and the admin UI,
#      where the setting is taken back, still opens.
#   3. Back to the fixture: the same pass opens "/" again.
#
# Needs the docker e2e stack (it restarts the daemon and reloads nginx).
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"
# shellcheck source=../lib/stack.sh
. "$DIR/lib/stack.sh"

COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
if ! command -v docker >/dev/null 2>&1 || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q unmask 2>/dev/null)" ] || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q nginx 2>/dev/null)" ]; then
    log_skip "88-gate-deny-native needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
    log_skip "88-gate-deny-native needs python3 to edit the fixture — skipped"
    exit 0
fi

# Addresses of this scenario's own.  The pass is bound to the first.
IP=198.51.100.188
IP_NEW=198.51.100.189
IP_BYPASS=203.0.113.222 # config.yml bypass_ips
UA_STALE='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36'
UA_OTHER='ExampleReader/3.2 (desktop)' # no browser, and no row of a list names it
CFG=/etc/unmask/config.yml
WORK="$(mktemp -d)"
SWITCHED=""

wait_healthz_200() {
    local i
    for i in $(seq 1 60); do
        [ "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "${BASE_URL}/unmask/healthz")" = 200 ] && return 0
        sleep 1
    done
    return 1
}
# switch_config <file>: install it as the daemon's config, restart the daemon
# (its start renders http.inc and protect.inc), reload nginx.
switch_config() {
    docker cp "$1" "$(docker compose -f "$COMPOSE" ps -q unmask):$CFG" >/dev/null 2>&1 \
        || { log "docker cp into the unmask container failed"; return 1; }
    stack_restart "$COMPOSE" || return 1
    wait_healthz_200 || { log "daemon did not come back"; return 1; }
    stack_reload "$COMPOSE"
}
cleanup() {
    local rc=$?
    # The scenarios after this one run on the fixture, whatever became of this.
    [ -z "$SWITCHED" ] || switch_config "$WORK/orig.yml" || rc=1
    rm -rf "$WORK"
    [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ] && exit 1
    exit "$rc"
}
trap cleanup EXIT

# get <path> <client ip> <ua> [cookie jar]: "<status> <what>", <what> being
# "block" (the page of a refusal), "challenge" or "other".
get() {
    local code what=other
    code=$(curl -sk -A "$3" -H "X-Forwarded-For: $2" -H 'Accept: text/html' ${4:+-b "$4"} \
        -o "$WORK/body" -w '%{http_code}' --max-time 10 "${BASE_URL}$1")
    if grep -q '__CHMODE__' "$WORK/body"; then
        what=challenge
    elif grep -q 'unmask:ban-deny' "$WORK/body"; then
        what=block
    fi
    echo "$code $what"
}

# --- a genuine pass, from the math CAPTCHA (as in scenario 53) ---------------
JAR="$WORK/jar"
pct=$(captcha_page_ct "${BASE_URL}/unmask/challenge/" -H "X-Forwarded-For: $IP")
[ -n "$pct" ] || { log_fail "the challenge page carried no ct"; exit 1; }
new=$(curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: $IP" "${BASE_URL}/unmask/api/captcha/new?ct=$pct")
field() { printf '%s' "$new" | python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1],""))' "$1" 2>/dev/null; }
sum=$(( $(field a) + $(field b) )) 2>/dev/null || { log_fail "captcha new failed: $new"; exit 1; }
verify=$(curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: $IP" -c "$JAR" -H 'Content-Type: application/json' \
    -d "{\"iv\":2,\"dt\":3000,\"token\":\"$(field token)\",\"answer\":\"$sum\",\"ct\":\"$(field ct)\",\"pow\":\"$(captcha_page_pow "$pct")\"}" \
    "${BASE_URL}/unmask/api/verify")
assert_in '"ok":1' "$verify" "captcha verify issues a pass cookie" || exit 1
assert_eq "200 other" "$(get / "$IP" "$UA_BROWSER" "$JAR")" "the pass is good: it opens /" || exit 1

# --- 1. a trap at deny --------------------------------------------------------
assert_eq "403 block" "$(get /deny-trap/x "$IP_NEW" "$UA_BROWSER")" "a trap whose row says deny: refused"
assert_eq "403 block" "$(get /deny-trap/x "$IP" "$UA_BROWSER" "$JAR")" "... with a valid pass as well"
assert_eq "403 challenge" "$(get /wp-login.php "$IP_NEW" "$UA_BROWSER")" "a trap that names no action is still a challenge"

# --- 2. the Operating mode and the stale-browser tier at deny ------------------
docker cp "$(docker compose -f "$COMPOSE" ps -q unmask):$CFG" "$WORK/orig.yml" >/dev/null 2>&1 \
    || { log_fail "could not read the daemon's config.yml"; exit 1; }
if ! python3 - "$WORK/orig.yml" "$WORK/deny.yml" <<'PY'
import sys
src = open(sys.argv[1]).read()
for old, new in (("  known_browser_action: pass\n", "  known_browser_action: deny\n"),
                 ("  stale_browser_action:    captcha_only\n", "  stale_browser_action:    deny\n")):
    assert src.count(old) == 1, old.strip() + " is not in the fixture once"
    src = src.replace(old, new)
open(sys.argv[2], "w").write(src)
PY
then
    log_fail "could not write the deny configuration"
    exit 1
fi
SWITCHED=1
switch_config "$WORK/deny.yml" || { log_fail "could not switch the stack to the deny configuration"; exit 1; }

assert_eq "403 block" "$(get / "$IP" "$UA_BROWSER" "$JAR")" "Operating mode at deny: a browser with a valid pass is refused"
assert_eq "403 block" "$(get / "$IP_NEW" "$UA_BROWSER")" "... and one without"
assert_eq "403 block" "$(get / "$IP" "$UA_STALE" "$JAR")" "an outdated browser with a valid pass is refused"
assert_eq "200 other" "$(get / "$IP_NEW" "$UA_PETALBOT")" "a crawler known by its name is not"
assert_eq "200 other" "$(get / "$IP_BYPASS" "$UA_STALE")" "nor is a bypass address"
assert_eq "200 other" "$(get / "$IP_NEW" "$UA_OTHER")" "nor what the other half of the Operating mode decides (unknown UA: pass)"
admin=$(get /unmask/admin/login "$IP" "$UA_BROWSER" "$JAR")
case "$admin" in
    "200 other"|"302 other"|"303 other") log_pass "the admin UI still opens ($admin)" ;;
    *) log_fail "the admin UI must stay reachable, got: $admin" ;;
esac

# --- 3. back ------------------------------------------------------------------
switch_config "$WORK/orig.yml" || { log_fail "could not switch the stack back"; exit 1; }
SWITCHED=""
assert_eq "200 other" "$(get / "$IP" "$UA_BROWSER" "$JAR")" "back on the fixture: the same pass opens / again"

exit 0
