#!/bin/bash
# 89: a crawler that goes by a browser's name, comes from dozens of a cloud
# provider's addresses and solves the proof of work at each gets a CAPTCHA
# behind it.
#
# Nothing on any one of its requests gives it away, so the daemon counts: 60
# addresses of one provider with one User-Agent in a day, none of them sent by a
# search engine or another site (internal/cloudherd).  nginx is told nothing of
# it, which leaves one hole to hold shut: a client that solves the proof of work
# of such a page for itself has an entry nginx would have taken for a pass.  The
# page's seed is made for no host a request can name (cookies.CaptchaLegHost),
# and this is where nginx's own module says no to it.
#
#   1. The first address gets the plain page; its proof of work opens "/list",
#      and earns the credential that carries a pass to another address (_bvj).
#   2. 60 addresses on -- some of them asked for a page, some sent a form, some
#      took the challenge from its own address -- the page names the herd and
#      asks for the CAPTCHA behind the proof of work.  That proof alone opens
#      nothing; with the CAPTCHA answered it does, for curl and for a real
#      browser.  A fetch is told the same reason.
#   3. Neither is there another way in for the herd: the proof of work of the
#      challenge's own address, or of its preview, opens nothing, and the
#      credential of step 1 carries no pass to an address of the herd.
#   4. The pass from step 1 is still good, and another browser on the same
#      network, or the same one elsewhere, still gets the plain page.
#   5. The daemon restarted: the herd is still one.
#
# The fixture lets known browsers in without a challenge, so the Operating mode
# is switched for this one.  Needs the docker e2e stack (it restarts the daemon
# and reloads nginx).
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"
# shellcheck source=../lib/stack.sh
. "$DIR/lib/stack.sh"
# shellcheck source=../lib/browser.sh
. "$DIR/lib/browser.sh"

COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
if ! command -v docker >/dev/null 2>&1 || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q unmask 2>/dev/null)" ] || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q nginx 2>/dev/null)" ]; then
    log_skip "89-cloud-herd-native needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
    log_skip "89-cloud-herd-native needs python3 to edit the fixture and to solve the proof of work — skipped"
    exit 0
fi

# 198.51.100.192/26 is Alibaba Cloud's in docker-compose.yml's network table; no
# other scenario has an address there, and none sends this User-Agent.
NET=198.51.100
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.8989.89 Safari/537.36'
UA_2='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.8989.89 Safari/537.36'
IP_ELSEWHERE=198.51.100.189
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

# open_page <path> <ip> <ua> [curl args...]: the page into $WORK/page, the
# status on stdout.
open_page() {
    local path=$1 ip=$2 ua=$3; shift 3
    curl -sk -A "$ua" -H "X-Forwarded-For: $ip" -H 'Accept: text/html' "$@" \
        -o "$WORK/page" -w '%{http_code}' --max-time 10 "${BASE_URL}$path"
}
get() { open_page /list "$@"; }
injected() { grep -oE "/\*__$1__\*/\"?[^\",]*" "$WORK/page" | head -1 | sed -E 's/^[^/]*\/\*[A-Z_]+\*\/"?//'; }
# said <ip> <ua>: "<status> <reason> <entry> <chain>" of the page it gets.
said() { local c; c=$(get "$@"); echo "$c $(injected CAPTCHA_FORCE) $(injected FORCE_RULE) $(injected CHMODE)"; }
# solved: the proof of work of the page in $WORK/page, as a _bv entry.
solved() { python3 "$DIR/lib/powsolve.py" "$(injected POW_SEED)" "$(injected ISSUED_AT)" "$(injected POW_DIFFICULTY)"; }

docker cp "$(docker compose -f "$COMPOSE" ps -q unmask):$CFG" "$WORK/orig.yml" >/dev/null 2>&1 \
    || { log_fail "could not read the daemon's config.yml"; exit 1; }
old='  known_browser_action: pass'
[ "$(grep -cxF -- "$old" "$WORK/orig.yml")" = 1 ] || { log_fail "'$old' is not in the fixture once"; exit 1; }
sed "s/^$old\$/  known_browser_action: pow_only/" "$WORK/orig.yml" > "$WORK/pow.yml"
SWITCHED=1
switch_config "$WORK/pow.yml" || { log_fail "could not switch the Operating mode to the proof of work"; exit 1; }

# --- 1. the first of them -----------------------------------------------------
assert_eq "403 none  pow_only" "$(said $NET.193 "$UA")" "the first address: a plain page" || exit 1
FIRST=$(solved)
assert_eq 200 "$(get $NET.193 "$UA" -b "_bv=$FIRST")" "... whose proof of work opens the page" || exit 1
FIRST_J=$(curl -sk -D - -o /dev/null -X POST -A "$UA" -H "X-Forwarded-For: $NET.193" -b "_bv=$FIRST" \
    -H 'Content-Type: application/json' "${BASE_URL}/unmask/api/bvj" \
    | sed -n 's/^[Ss]et-[Cc]ookie: _bvj=\([^;]*\).*/\1/p' | head -1)
[ -n "$FIRST_J" ] || { log_fail "/api/bvj gave no credential"; exit 1; }
# While they are no herd it does carry the pass to another address.
get $NET.194 "$UA" -b "_bvj=$FIRST_J" -D "$WORK/head" >/dev/null
assert_in 'X-Unmask-Mode: rebind' "$(cat "$WORK/head")" "... and is carried to another address there" || exit 1

# --- 2. dozens later ------------------------------------------------------------
for i in $(seq 195 221); do get "$NET.$i" "$UA" >/dev/null; done
for i in $(seq 222 237); do get "$NET.$i" "$UA" -d a=1 >/dev/null; done
for i in $(seq 238 253); do open_page /unmask/challenge/ "$NET.$i" "$UA" >/dev/null; done
assert_eq "403 cloud_herd alibaba pow_then_captcha" "$(said $NET.253 "$UA")" "60 addresses on: a CAPTCHA behind the proof of work" || exit 1
CT=$(injected CT)
POW=$(solved)
assert_eq "403 cloud_herd alibaba pow_then_captcha" "$(said $NET.253 "$UA" -b "_bv=$POW")" "that proof of work alone opens nothing"
new=$(curl -sk -A "$UA" -H "X-Forwarded-For: $NET.253" "${BASE_URL}/unmask/api/captcha/new?ct=$CT")
field() { printf '%s' "$new" | python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1],""))' "$1" 2>/dev/null; }
sum=$(( $(field a) + $(field b) )) 2>/dev/null || { log_fail "captcha new failed: $new"; exit 1; }
sleep 2.5 # the daemon takes no answer within two seconds of the page
verify() {
    curl -sk -A "$UA" -H "X-Forwarded-For: $NET.253" -c "$WORK/jar" -H 'Content-Type: application/json' \
        -d "{\"iv\":2,\"dt\":3000,\"token\":\"$(field token)\",\"answer\":\"$sum\",\"ct\":\"$(field ct)\",\"pow\":\"$1\"}" \
        "${BASE_URL}/unmask/api/verify"
}
assert_in 'pow_required' "$(verify "")" "nor does the CAPTCHA without it"
assert_in '"ok":1' "$(verify "$POW")" "the two together are a pass" || exit 1
assert_eq 200 "$(get $NET.253 "$UA" -b "$WORK/jar")" "... that opens the page"
json=$(curl -sk -A "$UA" -H "X-Forwarded-For: $NET.254" -H 'Accept: */*' -H 'Sec-Fetch-Dest: empty' "${BASE_URL}/list")
assert_in '"reason":"cloud_herd"' "$json" "a fetch is told the same"
run_playwright_test cloud_herd_flow.py "a real browser gets through the page: the proof of work, then the CAPTCHA"

# --- 3. no way round ------------------------------------------------------------
for path in /unmask/challenge/ '/unmask/challenge/?_preview=1'; do
    open_page "$path" $NET.247 "$UA" >/dev/null
    POW=$(solved)
    [ -n "$POW" ] || log_fail "$path: no proof of work in the page"
    assert_eq 403 "$(get $NET.247 "$UA" -b "_bv=$POW")" "the proof of work of $path opens nothing either"
done
get $NET.248 "$UA" -b "_bvj=$FIRST_J" -D "$WORK/head" >/dev/null
assert_eq "403 cloud_herd" "$(sed -nE '1s/^[^ ]+ ([0-9]+).*/\1/p' "$WORK/head") $(injected CAPTCHA_FORCE)" \
    "a pass of the proof of work is not carried to another address of the herd"

# --- 4. nobody else -------------------------------------------------------------
assert_eq 200 "$(get $NET.193 "$UA" -b "_bv=$FIRST")" "a pass from before is still good"
assert_eq "403 none  pow_only" "$(said $NET.253 "$UA_2")" "another browser on that network: a plain page"
assert_eq "403 none  pow_only" "$(said $IP_ELSEWHERE "$UA")" "the same browser elsewhere: a plain page"

# --- 5. a restart ---------------------------------------------------------------
if stack_restart "$COMPOSE" && wait_healthz_200; then
    assert_eq "403 cloud_herd alibaba pow_then_captcha" "$(said $NET.245 "$UA")" "the daemon restarted: it still knows the herd"
else
    log_fail "the daemon did not come back"
fi

exit 0
