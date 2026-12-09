#!/bin/bash
# 86: an event is recorded under the Host the visitor reached, on the
# nginx-module path.
#
# One daemon serves every vhost of the nginx in front of it, and the
# dashboard splits them by the event's site, which the daemon takes from the
# host nginx forwards: server.inc sets X-Original-Host and X-Forwarded-Host
# to $host, and empties X-Unmask-Site.  nginx's $host is lower-cased and has
# no port.  Overwritten, not passed through: a client that could name the
# site of its own request could file it under another site's records -- and
# have that site's challenge, honeypot and bypass settings applied to it.
#
#   - Host shop.example.com                          -> site=shop.example.com
#   - Host API.Example.com:8443                      -> site=api.example.com
#   - Host anything.invalid, with an X-Unmask-Site,
#     X-Original-Host and X-Forwarded-Host of its own -> site=anything.invalid
#
# Each request is a challenge serve (/login/ is a protected path in
# config.yml), which writes one event.  The events are read back with
# `unmask events` in the daemon's container, by the address each request
# came from.
#
# Needs the docker e2e stack (it reads the events inside the unmask container).
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
if ! command -v docker >/dev/null 2>&1 || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q unmask 2>/dev/null)" ]; then
    log_skip "86-site-from-host-native needs the docker e2e stack (unmask container) — skipped"
    exit 0
fi

# Addresses of this scenario's own, one per request, so each event can be
# told by its address.
IP_SHOP=192.0.2.57
IP_CASE=192.0.2.58
IP_FORGED=192.0.2.59

# serve <ip> <Host> [curl args]: one challenge serve, filed under that Host.
serve() {
    local ip="$1" host="$2"; shift 2
    curl -sk -o /dev/null -w '%{http_code}' --max-time 10 -A "$UA_BROWSER" \
        -H "X-Forwarded-For: $ip" -H "Host: $host" "$@" "${BASE_URL}/login/"
}

assert_eq 403 "$(serve "$IP_SHOP" shop.example.com)" "Host shop.example.com: the protected path serves the challenge (403)"
assert_eq 403 "$(serve "$IP_CASE" API.Example.com:8443)" "Host API.Example.com:8443: the challenge (403)"
assert_eq 403 "$(serve "$IP_FORGED" anything.invalid \
    -H 'X-Unmask-Site: customsite' -H 'X-Original-Host: forged-original.example' \
    -H 'X-Forwarded-Host: forged-forwarded.example')" \
    "Host anything.invalid with site headers of its own: the challenge (403)"

# Read the events back until all three serves are there.  The events CLI tails
# and never exits, so each read is a snapshot bounded by `timeout`: under a few
# seconds it prints nothing (docker exec and the CLI's start eat them), and an
# event is written up to a second after its request (InsertAsync).  So: an 8 s
# window, read again until every address shows up or 30 s pass.
dump=""
deadline=$(( $(date +%s) + 30 ))
while :; do
    dump=$(timeout 8 docker compose -f "$COMPOSE" exec -T unmask \
        unmask events -config /etc/unmask/config.yml -phase serve --since 0 --poll-ms 100 \
        2>/dev/null || true)
    miss=0
    for ip in "$IP_SHOP" "$IP_CASE" "$IP_FORGED"; do
        printf '%s\n' "$dump" | grep -qF " ip=$ip " || { miss=1; break; }
    done
    { [ "$miss" -eq 0 ] || [ "$(date +%s)" -ge "$deadline" ]; } && break
    sleep 1
done

# site_of <ip> -> the site of that address's serve event ("" when none).
site_of() {
    printf '%s\n' "$dump" | grep -F " ip=$1 " | tail -1 | grep -oE ' site=[^ ]*' | sed 's/^ site=//'
}

assert_eq shop.example.com "$(site_of "$IP_SHOP")" "the serve to Host shop.example.com is filed under it"
assert_eq api.example.com "$(site_of "$IP_CASE")" "Host API.Example.com:8443 is filed lower-cased, without the port"
assert_eq anything.invalid "$(site_of "$IP_FORGED")" \
    "a client's X-Unmask-Site / X-Original-Host / X-Forwarded-Host do not move it off the Host it reached"
if [ "${_E2E_FAILS:-0}" -gt 0 ]; then
    log "--- serve events read back ---"
    printf '%s\n' "$dump" | grep -E " ip=192\.0\.2\.5[7-9] " | sed 's/^/    /'
fi

exit 0
