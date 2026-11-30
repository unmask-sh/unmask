#!/bin/bash
# 78: a long value in a request does not get it past the challenge.
#
# The daemon repeats some of a request's own values in the header of its
# answer: a form post the gates refuse is sent back to the page it came from
# (303 to the Referer), a pass is added to the _bv the client sent.  nginx
# reads that header into proxy_buffer_size -- 4096 bytes as shipped -- and
# one that does not fit is a 502 of nginx's own, which the rendered
# fail-open took for a daemon that is down: it replayed the request to the
# site.  A form posted with a Referer of 5 KB, and no pass at all, was
# answered by the site.
#
# The daemon holds each such value to a length now, and the rendered
# fail-open replays only for a daemon nginx could not connect to.  Here the
# first is asked of the real stack (the second needs a daemon that answers
# badly: the render tests' rig stands one in,
# TestNginxFailsOpenOnlyForADaemonItCouldNotReach):
#   1. a form posted with no pass and a long same-origin Referer gets the
#      challenge, on the location-scope and the server-scope vhost; a PUT
#      and a DELETE likewise
#   2. at an ordinary length the Referer is still where the post is sent
#      back to (303): the limit took nothing from the feature
#   3. a long _bv that is no pass, and a long address, get the challenge
#      (a form posted to a long address from a page of ordinary length is
#      sent back to that page, as any refused post is)
#   4. none of those requests is logged as let through (why= is empty on
#      every line: unmask answered), and the daemon is up at the end
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"

COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
M="lv$$"
# A curl User-Agent: in this stack's configuration a known browser passes on
# the Global axis, and a curl on a plain path is the client that is asked to
# prove itself (as in 35 and 69).  The fetch-metadata headers make it a page
# navigation to the daemon, which is what a form post is.
UA="$UA_CURL"
long() { head -c "$1" /dev/zero | tr '\0' "${2:-a}"; }
NAV=(-H "Sec-Fetch-Dest: document" -H "Sec-Fetch-Mode: navigate" -H "Accept: text/html,application/xhtml+xml")

# answer <base url> <ip> <method> <path> [curl args...] -> "<status> <first bytes of the body>"
answer() {
    local base="$1" ip="$2" method="$3" path="$4"; shift 4
    curl -sk --max-time 10 -o - -w '\n%{http_code}' -X "$method" -A "$UA" \
        -H "X-Forwarded-For: $ip" "${NAV[@]}" "$@" "${base}${path}" | tr -d '\r' | awk '
            { lines[NR] = $0 }
            END { printf "%s %s\n", lines[NR], substr(lines[1] lines[2] lines[3], 1, 80) }'
}
# challenged <label> <answer>: the challenge page (403), and not the site's page.
challenged() {
    local label="$1" got="$2"
    case "$got" in
        *"[unmask e2e"*) log_fail "$label: the site answered ($got)" ;;
        "403 "*)         log_pass "$label: the challenge (403)" ;;
        *)               log_fail "$label: answered $got, want the challenge (403)" ;;
    esac
}

# 1. No pass, a form post, a same-origin Referer far past what a Location
#    can carry.  The location-scope vhost and the server-scope one.
for n in 3000 5000 7000; do
    ref="${BASE_URL}/form/order?$(long "$n")"
    challenged "a form posted with a Referer of $n bytes" \
        "$(answer "$BASE_URL" 203.0.113.150 POST "/form/check?$M-post$n" --data 'name=a&qty=1' -H "Referer: $ref")"
done
ref="${BASE_URL}/form/order?$(long 5000)"
challenged "a PUT with a Referer of 5000 bytes" \
    "$(answer "$BASE_URL" 203.0.113.151 PUT "/form/check?$M-put" --data 'name=a' -H "Referer: $ref")"
challenged "a DELETE with a Referer of 5000 bytes" \
    "$(answer "$BASE_URL" 203.0.113.151 DELETE "/form/check?$M-delete" -H "Referer: $ref")"
ref="${SRV_SCOPE_URL}/form/order?$(long 5000)"
challenged "the same post on the server-scope vhost" \
    "$(answer "$SRV_SCOPE_URL" 203.0.113.152 POST "/form/check?$M-srv" --data 'name=a&qty=1' -H "Referer: $ref")"

# 2. A Referer of ordinary length: the refused post goes back to its page.
resp=$(curl -sk --max-time 10 -D - -o /dev/null -X POST --data 'name=a&qty=1' -A "$UA" \
    -H "X-Forwarded-For: 203.0.113.153" "${NAV[@]}" \
    -H "Referer: ${BASE_URL}/form/order?step=2" "${BASE_URL}/form/check?$M-back")
assert_eq 303 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" \
    "a refused form post with an ordinary Referer is sent back to its page (303)"
assert_eq "/form/order?step=2" "$(printf '%s' "$resp" | sed -n 's/^location: *//Ip' | tr -d '\r' | head -1)" \
    "the 303 points at the page the form was posted from"

# 3. Other values a client can make long: a _bv that is no pass (what is
#    kept of it would go back in a Set-Cookie), and the address itself.
challenged "a GET with a _bv of 7000 bytes that is no pass" \
    "$(answer "$BASE_URL" 203.0.113.154 GET "/?$M-cookie" -H "Cookie: _bv=$(long 7000 A)")"
challenged "a form posted with that cookie and a long Referer" \
    "$(answer "$BASE_URL" 203.0.113.154 POST "/form/check?$M-both" --data 'name=a' \
        -H "Cookie: _bv=$(long 3500 A)~$(long 3000 B)" -H "Referer: ${BASE_URL}/form/order?$(long 5000)")"
challenged "a GET for an address of 7000 bytes" \
    "$(answer "$BASE_URL" 203.0.113.155 GET "/search?$M-uri&q=$(long 7000 q)")"
# A form posted to such an address from a page of ordinary length goes back
# to that page: the answer names the Referer, not the address posted to.
resp=$(curl -sk --max-time 10 -D - -o /dev/null -X POST --data 'name=a' -A "$UA" \
    -H "X-Forwarded-For: 203.0.113.155" "${NAV[@]}" \
    -H "Referer: ${BASE_URL}/form/order?step=2" "${BASE_URL}/search?$M-uripost&q=$(long 7000 q)")
assert_eq 303 "$(printf '%s' "$resp" | head -1 | grep -oE '[0-9]{3}' | head -1)" \
    "a form posted to an address of 7000 bytes is sent back to its page (303)"
assert_eq "/form/order?step=2" "$(printf '%s' "$resp" | sed -n 's/^location: *//Ip' | tr -d '\r' | head -1)" \
    "the 303 names the page it was posted from, not the address posted to"
challenged "the same post with no page to go back to" \
    "$(answer "$BASE_URL" 203.0.113.157 POST "/search?$M-uribare&q=$(long 7000 q)" --data 'name=a')"

# 4. What nginx made of them.  A request the fail-open replays is logged
#    with why=down; one unmask answered -- the challenge, the 303 -- with
#    an empty why=.  Read off the readable copy of the line, as 77 does.
if command -v docker >/dev/null 2>&1 && [ -n "$(docker compose -f "$COMPOSE" ps -q nginx 2>/dev/null)" ]; then
    lines=$(docker compose -f "$COMPOSE" exec -T nginx \
        sh -c "grep -hF -- '$M-' /var/log/nginx/unmask-decisions.log 2>/dev/null" 2>/dev/null | tr -d '\r')
    seen=$(printf '%s\n' "$lines" | grep -c "$M-")
    if [ "$seen" -lt 8 ]; then
        log_fail "only $seen of this scenario's requests are in the access log"
    else
        passed=$(printf '%s\n' "$lines" | grep -v ' why=$' | sed 's/"\(GET\|POST\|PUT\|DELETE\) \([^? ]*?[a-z0-9-]*\)[^"]*"/"\1 \2..."/' | cut -c1-200)
        if [ -z "$passed" ]; then
            log_pass "none of the $seen requests is logged as let through (why= is empty on every line)"
        else
            log_fail "logged as let through: $passed"
        fi
    fi
else
    log_skip "the access log is read from the docker e2e stack's nginx container — skipped"
fi
assert_eq 200 "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "${BASE_URL}/unmask/healthz")" \
    "the daemon is up and was never the reason (healthz 200)"
