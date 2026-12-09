#!/bin/bash
# 84: a search crawler from inside its vendor's published range passes, on the
# nginx-module path; the same name from just outside the range is judged.
#
# Google publishes the addresses its crawlers come from, so the name
# "Googlebot" proves nothing by itself: from any other address it is judged
# like any client (scenario 15 pins that side).  From inside those addresses
# the request passes on the address -- a bypass address, past every axis, a
# protected path included -- and nginx logs why=ip for it.
#
# The range is a test one, written to the file a hub pull writes
# (iprange/googlebot.json) and dated now, so it wins over the snapshot the
# build carries.  /login/ is a protected path in config.yml: a client nothing
# lets through is challenged there whatever its User-Agent.
#
#   - before the range is listed, Googlebot from it   -> challenged (403)
#   - listed: Googlebot from inside the range         -> the site's page (200), why=ip
#   -         Googlebot from just outside the range   -> challenged (403)
#   - the list taken away again, from inside          -> challenged (403)
#
# Flow: write the file, restart the daemon (its start renders http.inc with
# the range), reload nginx, ask; then take the file away the same way.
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
    log_skip "84-crawler-in-range-native needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi

OVERRIDE=/var/lib/unmask/iprange/googlebot.json
# A range and addresses of this scenario's own: no other scenario lists them
# for a bypass or a ban, and nothing else of the suite comes from them.
RANGE=192.0.2.64/29
IP_IN=192.0.2.66
IP_OUT=192.0.2.72         # the first address past the range
M="cr$$"

admin_exec() {
    docker compose -f "$COMPOSE" exec -T --user root unmask sh -c "$1"
}
healthz() {
    curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "${BASE_URL}/unmask/healthz"
}
wait_healthz_200() {
    local i
    for i in $(seq 1 60); do
        [ "$(healthz)" = 200 ] && return 0
        sleep 1
    done
    return 1
}
# apply: restart the daemon (its start re-renders the includes) and reload
# nginx so it reads the render.
apply() {
    stack_restart "$COMPOSE" || return 1
    wait_healthz_200 || { log "daemon did not come back (healthz $(healthz))"; return 1; }
    docker compose -f "$COMPOSE" exec -T nginx /usr/sbin/nginx -c /etc/nginx/nginx.conf -s reload >/dev/null 2>&1 \
        || { log "nginx -s reload failed"; return 1; }
    sleep 1
}
nginx_emerg_count() {
    docker compose -f "$COMPOSE" exec -T nginx sh -c 'grep -c "\[emerg\]" /var/log/nginx/error.log 2>/dev/null || true' | tr -d '\r'
}
# line_of <tag> -> the last logged line whose request names the tag.
line_of() {
    docker compose -f "$COMPOSE" exec -T nginx \
        sh -c "grep -hF -- '$1' /var/log/nginx/unmask-decisions.log 2>/dev/null | tail -1" 2>/dev/null | tr -d '\r'
}
# ask <status wanted> <why wanted> <label> <ip> <case>: a Googlebot GET of a
# protected page; the answer's status, and the request's why= on the line
# nginx logs ("ip" = let through on the address; "" = unmask answered it).
ask() {
    local code="$1" want="$2" label="$3" ip="$4" tag="$M-$5" got line
    got=$(curl -sk -A "$UA_GOOGLEBOT" -H "X-Forwarded-For: $ip" -o /dev/null -w '%{http_code}' \
        --max-time 10 "${BASE_URL}/login/$tag")
    assert_eq "$code" "$got" "$label -> $code"
    line=$(line_of "$tag")
    if [ -z "$line" ]; then
        log_fail "$label: the request left no access-log line"
        return
    fi
    case "$line" in
        *" why="*) assert_eq "$want" "${line##* why=}" "$label -> why=${want:-(none: unmask answered)}" ;;
        *)         log_fail "$label: the line carries no why= at all: $line" ;;
    esac
}

# Take the file away on the way out; keep assert.sh's exit guard (a bare
# `trap ... EXIT` would shadow it and hide a FAIL).
MUTATED=0
cleanup() {
    local rc=$?
    if [ "$MUTATED" = "1" ]; then
        admin_exec "rm -f '$OVERRIDE'" >/dev/null 2>&1 || true
        apply || { log_fail "cleanup: the stack did not come back"; rc=1; }
    fi
    if [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ]; then
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT

# Before: the address is nobody's range, so the name buys nothing.
ask 403 "" "before the range is listed, Googlebot from it" "$IP_IN" before

emerg_before=$(nginx_emerg_count)
MUTATED=1
# Dated now, like a copy just pulled: the loader takes whichever copy of a
# vendor file the vendor dated later, so a fixed old date would lose to the
# snapshot the binary carries.
NOW=$(date -u +%Y-%m-%dT%H:%M:%S.000000)
admin_exec "mkdir -p \"\$(dirname '$OVERRIDE')\" && printf '%s' '{\"creationTime\":\"$NOW\",\"prefixes\":[{\"ipv4Prefix\":\"$RANGE\"}]}' > '$OVERRIDE'"
if ! apply; then
    log_fail "the stack did not come back with the range listed"
    exit 1
fi
assert_eq "${emerg_before:-0}" "$(nginx_emerg_count)" "nginx loads the render with the range (no new [emerg])"
if admin_exec "grep -qF '$RANGE' /etc/unmask/http.inc"; then
    log_pass "the render carries the listed range"
else
    log_fail "the listed range is not in the rendered http.inc"
fi

ask 200 ip "Googlebot from inside the range"      "$IP_IN"  in
ask 403 "" "Googlebot from just outside the range" "$IP_OUT" out

# Taken away again: the address is nobody's range once more.
MUTATED=0
admin_exec "rm -f '$OVERRIDE'"
if ! apply; then
    log_fail "the stack did not come back without the range"
    exit 1
fi
ask 403 "" "the range taken away, Googlebot from inside it" "$IP_IN" after

exit 0
