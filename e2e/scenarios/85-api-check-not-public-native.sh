#!/bin/bash
# 85: on the nginx-module path a client cannot reach the daemon's
# /unmask/api/check; server.inc answers it 404 itself.
#
# The endpoint is the Web Bot Auth / Privacy Pass verifier behind the
# module's detours: nginx asks it from an internal location
# (/_unmask/_signed_verify, /_unmask/_pat_verify) and reads the answer's
# headers.  Nothing about it is for a client, so `location =
# /unmask/api/check { return 404; }` keeps it off the public /unmask/ proxy,
# whatever headers the request carries.
#
#   - GET and POST /unmask/api/check, with a forged X-Original-IP and
#     X-Original-URI                                -> 404, not the check's answer
#   - spellings nginx takes for the same path (an escaped letter, a doubled
#     slash, a query)                               -> 404, not the check's answer
#   - spellings the daemon has no route for (the per-site path it once had,
#     a trailing slash)                             -> 404
#   - the rest of /unmask/ is still proxied         -> /unmask/healthz 200
#
# "Not the check's answer": the check answers with X-Unmask-Action, which a
# 404 nginx wrote itself does not carry.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

IP=192.0.2.63
HDR="$(mktemp)"
cleanup() { local rc=$?; rm -f "$HDR"; [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ] && exit 1; exit "$rc"; }
trap cleanup EXIT

# probe <method> <path>: the status, with the answer's headers in $HDR.  The
# forged headers name the configured bypass address (config.yml bypass_ips)
# and a trap, as a request that meant to pass itself off as nginx's would.
probe() {
    curl -sk -X "$1" -o /dev/null -D "$HDR" -w '%{http_code}' --max-time 10 \
        -A "$UA_BROWSER" -H "X-Forwarded-For: $IP" \
        -H 'X-Original-IP: 203.0.113.222' -H 'X-Original-URI: /wp-login.php' \
        "${BASE_URL}$2"
}
not_the_check() {
    if grep -qi '^X-Unmask-Action:' "$HDR"; then
        log_fail "$1: the answer carries the check's X-Unmask-Action -- the request reached it"
    else
        log_pass "$1: not the check's answer (no X-Unmask-Action)"
    fi
}

for m in GET POST; do
    for p in /unmask/api/check '/unmask/api/%63heck' /unmask//api/check '/unmask/api/check?site=default'; do
        assert_eq 404 "$(probe "$m" "$p")" "$m $p is not public (404)"
        not_the_check "$m $p"
    done
    for p in /unmask/api/default/check /unmask/api/check/; do
        assert_eq 404 "$(probe "$m" "$p")" "$m $p is no route of the daemon's (404)"
        not_the_check "$m $p"
    done
done

# The block is the one path: the rest of the daemon's mount is proxied.
assert_eq 200 "$(probe GET /unmask/healthz)" "/unmask/healthz still reaches the daemon (200)"

exit 0
