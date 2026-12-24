#!/bin/bash
# 79: a crawler-list name held to its vendor's addresses, on the nginx-module
# path (nginxconf/uagate.go).
#
# "DatadogSynthetics" is on the crawler list among the monitors, which pass on
# their name.  A browser test wears it at the end of a browser's User-Agent,
# so anyone can; and the addresses those tests come from are published, but
# carry whatever a Datadog account's test sends, so they are no addresses to
# bypass.  The render holds the two together: the name is a name only from
# those addresses, and those addresses are nothing without the name.
# AhrefsBot is held to Ahrefs' addresses in the same way.
#
# Each list is given a test range here, in the override file a hub pull
# writes, dated now -- which also makes the address data fresh, so the gates
# are in force whatever the age of the snapshot the build carries.  One
# address is on both lists: it counts for the name of either vendor.
#
# The client is a browser the stack challenges when it has no name: a stale
# Chrome (scenario 52's; config.yml's stale-browser tier), which a name on the
# crawler list is let past.
#
#   - the name, from inside the range, GET        -> the site's page, on the name
#   - the name, from just outside it              -> challenged
#   - the name in lower case, from outside        -> challenged
#   - no name, from inside the range              -> challenged (not bypassed)
#   - the name, from inside the range, POST       -> challenged (a name passes fetches)
#   - AhrefsBot, from the address both lists have -> the site's page, on the name
#   - AhrefsBot, from Datadog's range alone       -> challenged (another vendor's address)
#   - a name no list holds, from outside          -> the site's page, on the name, as before
#
# What the trap does with the name is the log reader's, off in this harness:
# nginxlog's TestHoneypotBanAddressHeldName, and the rig on a real nginx.
#
# Flow: write the overrides, restart the daemon (its start re-renders
# http.inc), reload nginx, ask; then take the overrides away the same way.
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
    log_skip "79-name-held-to-address needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi

OVERRIDE=/var/lib/unmask/iprange/datadog-synthetics.json
OVERRIDE_AHREFS=/var/lib/unmask/iprange/ahrefs.json
# A range and addresses of this scenario's own (no other scenario's bypass or
# ban list holds them).
RANGE=192.0.2.16/29
IP_IN=192.0.2.18
IP_BOTH=192.0.2.19
IP_OUT=192.0.2.26
IP_OUT2=192.0.2.27
IP_OUT3=192.0.2.28
M="dd$$"
# A client the stack challenges when it has no name: a stale Chrome (52).
UA_STALE='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36'
UA_NAMED="$UA_STALE DatadogSynthetics"
UA_LOWER="$UA_STALE datadogsynthetics"
UA_AHREFS="$UA_STALE (compatible; AhrefsSiteAudit/6.1; +http://ahrefs.com/robot/site-audit)"
UA_OTHER="$UA_STALE StatusCake"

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
    stack_reload "$COMPOSE"
}
nginx_emerg_count() {
    docker compose -f "$COMPOSE" exec -T nginx sh -c 'grep -c "\[emerg\]" /var/log/nginx/error.log 2>/dev/null || true' | tr -d '\r'
}
http_inc() {
    docker compose -f "$COMPOSE" exec -T unmask cat /etc/unmask/http.inc 2>/dev/null || true
}
# line_of <tag> -> the last logged line whose request names the tag.
line_of() {
    docker compose -f "$COMPOSE" exec -T nginx \
        sh -c "grep -hF -- '$1' /var/log/nginx/unmask-decisions.log 2>/dev/null | tail -1" 2>/dev/null | tr -d '\r'
}
# ask <status wanted> <ground wanted> <label> <ip> <ua> <case> [curl args]:
# the answer's status, and the request's why= on the line nginx logs ("name" =
# let through on the name; "" = unmask answered it).
ask() {
    local code="$1" want="$2" label="$3" ip="$4" ua="$5" tag="$M-$6"; shift 6
    local got
    got=$(curl -sk -A "$ua" -H "X-Forwarded-For: $ip" -o /dev/null -w '%{http_code}' --max-time 10 "$@" "${BASE_URL}/$tag")
    assert_eq "$code" "$got" "$label -> $code"
    local line; line=$(line_of "$tag")
    if [ -z "$line" ]; then
        log_fail "$label: the request left no access-log line"
        return
    fi
    case "$line" in
        *" why="*) assert_eq "$want" "${line##* why=}" "$label -> why=${want:-(none: unmask answered)}" ;;
        *)         log_fail "$label: the line carries no why= at all: $line" ;;
    esac
}

# Take the override away on the way out; keep assert.sh's exit guard (a bare
# `trap ... EXIT` would shadow it and hide a FAIL).
MUTATED=0
cleanup() {
    local rc=$?
    if [ "$MUTATED" = "1" ]; then
        admin_exec "rm -f '$OVERRIDE' '$OVERRIDE_AHREFS'" >/dev/null 2>&1 || true
        apply || { log_fail "cleanup: the stack did not come back"; rc=1; }
    fi
    if [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ]; then
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT

emerg_before=$(nginx_emerg_count)
MUTATED=1
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
admin_exec "mkdir -p \"\$(dirname '$OVERRIDE')\" && printf '%s' '{\"creationTime\":\"$NOW\",\"prefixes\":[{\"ipv4Prefix\":\"$RANGE\"}]}' > '$OVERRIDE' && printf '%s' '{\"creationTime\":\"$NOW\",\"prefixes\":[{\"ipv4Prefix\":\"$IP_BOTH\"}]}' > '$OVERRIDE_AHREFS'"
if ! apply; then
    log_fail "the stack did not come back with the override lists"
    exit 1
fi
assert_eq "${emerg_before:-0}" "$(nginx_emerg_count)" "nginx loads the render with the gates (no new [emerg])"
inc=$(http_inc)
if [ -n "$inc" ]; then
    # The prefixes in one gate's geo block, its default left out.
    gate_nets() { printf '%s\n' "$inc" | sed -n "/^geo \$remote_addr \$unmask_gated_net_$1 {\$/,/^}/p" | sed -n 's/^ *\([0-9a-f.:/]*\) 1;$/\1/p' | tr '\n' ' '; }
    assert_eq "$RANGE " "$(gate_nets datadog)" "the Datadog gate holds its list's range"
    assert_eq "$IP_BOTH " "$(gate_nets ahrefs)" "the Ahrefs gate holds its list's address"
    case "$inc" in
        *'"~*DatadogSynthetics" 1;'*) log_fail "the held name is still on the plain UA list" ;;
        *)                              log_pass "the held name is off the plain UA list" ;;
    esac
else
    log_fail "could not read the rendered http.inc"
fi

ask 200 name "the name, from the vendor's range"                 "$IP_IN"   "$UA_NAMED" in
ask 403 ""   "the name, from just outside the range"             "$IP_OUT"  "$UA_NAMED" out
ask 403 ""   "the name in lower case, from outside the range"    "$IP_OUT2" "$UA_LOWER" lower
ask 403 ""   "no name, from the vendor's range (not bypassed)"   "$IP_IN"   "$UA_STALE" bare
ask 403 ""   "the name, from the vendor's range, POST"           "$IP_IN"   "$UA_NAMED" post -X POST -d a=1
ask 200 name "the name, from an address on both lists"           "$IP_BOTH" "$UA_NAMED" both
ask 200 name "Ahrefs' name, from an address on both lists"       "$IP_BOTH" "$UA_AHREFS" ahrefs
ask 403 ""   "Ahrefs' name, from Datadog's range alone"          "$IP_IN"   "$UA_AHREFS" elsewhere
ask 200 name "a name no list holds, from outside (as before)"    "$IP_OUT3" "$UA_OTHER" other

exit 0
