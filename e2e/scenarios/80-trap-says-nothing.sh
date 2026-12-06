#!/bin/bash
# 80: a trap bans only a request that says nothing of where it came from:
# not one that carries an Origin header, and none over plain HTTP, where no
# request can say anything.
#
# A browser's WebSocket handshake carries no Sec-Fetch-* and no Referer --
# only Origin ("null" from an opaque origin), which a page cannot take off.
# A page anywhere could open a WebSocket to a trap URL and have its visitor
# banned as a scanner.  So a trip with an Origin gets the trap's answer and
# bans nobody.
#
# A browser sends Sec-Fetch-* only to an HTTPS destination, and a page can
# tell it to send no Referer: over plain HTTP a link somebody was sent, or
# an image on somebody else's page, arrives as bare as a scanner's request.
# Banned, the ban held the visitor's whole address (a plaintext request has
# no TLS fingerprint).  So a plaintext trip gets the trap's answer and bans
# nobody, whatever nginx.https_redirect says (it is off in this stack).
#
#   - a trap request with only an Origin      -> the trap's answer, no ban
#   - the same with Origin: null              -> the trap's answer, no ban
#   - the same request with nothing           -> the trap's answer, banned
#   - a bare trap request over plain HTTP     -> the trap's answer, no ban
#   - the same request over HTTPS             -> the trap's answer, banned
#
# Asked of the daemon's forward-auth endpoint directly (like scenarios 05 and
# 47), which reads the request's own headers: the access-log reader that
# bans for the nginx module is off in this harness, and its side is covered
# by the Go tests (nginxlog's TestOnLineHoneypotPlaintextBansNobody,
# TestParseTripFields and TestTripBannable) and, for the og= field nginx
# writes, by the render tests on a real nginx (TestNginxLogsWhatAPassHolderWasRefused).  Whether a client is banned is read off a second,
# ordinary request from its address: a ban answers it with reason ban:*.
#
# Addresses of this scenario's own: no other scenario bans or bypasses them.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

ADMIN_URL=${ADMIN_URL:-http://127.0.0.1:19477}
if ! curl -sk -o /dev/null --max-time 4 "${ADMIN_URL}/unmask/healthz"; then
    log_skip "80-trap-says-nothing needs the admin port (19477) — skipped"
    exit 0
fi

# check <uri> <ip> [curl args...] -> prints "code|reason"
check() {
    local uri="$1" ip="$2" hdrfile code reason
    shift 2
    hdrfile="$(mktemp)"
    code=$(curl -sk -o /dev/null -D "$hdrfile" -w '%{http_code}' \
        -A "$UA_BROWSER" -H "X-Original-URI: $uri" -H "X-Original-IP: $ip" \
        -H "X-Original-Host: localhost" "$@" "${ADMIN_URL}/unmask/api/check")
    reason=$(grep -i '^X-Unmask-Reason:' "$hdrfile" | head -1 | tr -d '\r' | sed 's/^[^:]*: *//')
    rm -f "$hdrfile"
    echo "${code}|${reason}"
}

fails=0

# trip <name> <ip> <want: banned|free> [curl args...]
trip() {
    local name="$1" ip="$2" want="$3" r code reason
    shift 3
    r=$(check "/wp-login.php" "$ip" "$@")
    code="${r%%|*}"; reason="${r#*|}"
    case "$reason" in
        *honeypot*) log_pass "$name: the trap answered (code=$code reason=$reason)" ;;
        *) log_fail "$name: the trap did not answer (code=$code reason=$reason)"; fails=$((fails+1)) ;;
    esac
    r=$(check "/index.html" "$ip")
    code="${r%%|*}"; reason="${r#*|}"
    case "$want:$reason" in
        banned:ban:*) log_pass "$name: banned (the next request: code=$code reason=$reason)" ;;
        free:ban:*)   log_fail "$name: banned (the next request: code=$code reason=$reason)"; fails=$((fails+1)) ;;
        free:*)       log_pass "$name: no ban (the next request: code=$code reason=$reason)" ;;
        *)            log_fail "$name: not banned (the next request: code=$code reason=$reason)"; fails=$((fails+1)) ;;
    esac
}

trip "a WebSocket handshake from another site's page" 192.0.2.50 free \
    -H "Origin: https://elsewhere.example" -H "Upgrade: websocket" -H "Connection: Upgrade" \
    -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="
trip "a trap request with only Origin: null"           192.0.2.51 free -H "Origin: null"
trip "the same trap request with nothing"               192.0.2.52 banned
trip "a bare trap request over plain HTTP" 192.0.2.54 free -H "X-Original-Scheme: http"
trip "a bare trap request over HTTPS"      192.0.2.55 banned -H "X-Original-Scheme: https"

exit "$fails"
