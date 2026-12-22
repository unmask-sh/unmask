#!/bin/bash
# 82: a pass that ends as a download: nginx's word to the page.
#
# When the address behind a passed challenge answers with a file, the browser
# keeps the challenge page (or its relay) on screen and tells it nothing.
# The page leaves with a mark -- the cookie _bvd, eight characters of its own
# -- and the rendered http.inc answers that mark on a file with the same
# cookie rewritten: _bvd=a.<mark> for a Content-Disposition: attachment,
# _bvd=f.<mark> for a type no browser shows.  The page reads it and says that
# the download has started (e2e/ui/download-stay.test.js has that half).
#
# Asked here of the real stack, as a client the gate lets through:
#
#   - a file by its type, with the mark                 -> _bvd=f.<mark>
#   - the same from a browser that names no Sec-Fetch-Dest -> _bvd=f.<mark>
#   - the same where a service worker passed the
#     navigation on (Sec-Fetch-Dest: empty)             -> _bvd=f.<mark>
#   - the same without the mark, or with something
#     else under its name                               -> nothing added
#   - the same as an image, by a fetch, or by HEAD      -> nothing added
#   - a page, a missing file                            -> nothing added
#   - the application's attachment                      -> _bvd=a.<mark>
#   - the application's page                            -> nothing added
#   - a file the application hands to nginx
#     (X-Accel-Redirect)                                -> _bvd=a.<mark>
#   - a location with an add_header of its own          -> nothing added
#   - the same with the line UPGRADING.md gives         -> _bvd=f.<mark>
#   - a download the location's own header makes,
#     the line below it                                 -> _bvd=a.<mark>
#   - a client that is challenged instead               -> nothing added
#
# And what the challenge page is told of the visit: a page a download leaves
# on screen steps back by itself only when the browser counted the visit to
# the visitor (Sec-Fetch-User: ?1), which has to reach the daemon through
# nginx.
#
# The client addresses are this scenario's own (203.0.113.120-124); no other
# scenario bans or bypasses them.

set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/env.sh
. "$DIR/lib/env.sh"
# shellcheck source=../lib/assert.sh
. "$DIR/lib/assert.sh"

hd=$(mktemp); body=$(mktemp)
# Chained to assert.sh's exit guard, which a trap of our own would replace.
trap 'rc=$?; rm -f "$hd" "$body"; (exit $rc); _e2e_exit_guard' EXIT

MARK=e2e82dlm
TAB='Sec-Fetch-Dest: document'

# ask <ip> <path> [curl args...]: one request as a browser the gate lets
# through; the answer's headers land in $hd and its body in $body.
ask() {
    local ip=$1 path=$2; shift 2
    : >"$hd"; : >"$body"
    curl -sk -A "$UA_BROWSER" -H "X-Forwarded-For: $ip" -D "$hd" -o "$body" "$@" "${BASE_URL}${path}"
}
status()  { sed -n '1s/^HTTP[^ ]* \([0-9]*\).*/\1/p' "$hd" | tr -d '\r'; }
# The _bvd cookies the answer sets, one per line ("-" when it sets none).
answers() {
    local a; a=$(tr -d '\r' <"$hd" | grep -i '^set-cookie: _bvd=' | sed 's/^[^:]*: //')
    printf '%s' "${a:--}"
}
cookie_of() { printf '_bvd=%s.%s; Path=/; Max-Age=20; SameSite=Lax' "$1" "$MARK"; }

# told <kind: a|f> <label> <body the answer must carry> <ip> <path> [curl args...]
told() {
    local kind=$1 label=$2 want_body=$3; shift 3
    ask "$@"
    assert_eq 200 "$(status)" "$label: answered by the site"
    assert_eq "$(cookie_of "$kind")" "$(answers)" "$label: the answer carries the page's mark"
    assert_in "$want_body" "$(cat "$body")" "$label: the answer is the file"
}
# untold <status> <label> <body the answer must carry, or ""> <ip> <path> [curl args...]
untold() {
    local want=$1 label=$2 want_body=$3; shift 3
    ask "$@"
    assert_eq "$want" "$(status)" "$label: status"
    assert_eq "-" "$(answers)" "$label: nothing added"
    [ -z "$want_body" ] || assert_in "$want_body" "$(cat "$body")" "$label: the answer is the site's"
}

M=(-H "Cookie: _bvd=$MARK")

# A file by its type.
IP=203.0.113.120
told   f   "a zip, the mark and a navigation"       "[unmask e2e dl zip]"  "$IP" /dl/a.zip "${M[@]}" -H "$TAB"
told   f   "a zip, no Sec-Fetch-Dest"                "[unmask e2e dl zip]"  "$IP" /dl/a.zip "${M[@]}"
told   f   "a zip, passed on by a service worker"   "[unmask e2e dl zip]"  "$IP" /dl/a.zip "${M[@]}" -H 'Sec-Fetch-Dest: empty' -H 'Sec-Fetch-Mode: navigate'
told   f   "a zip, the mark among other cookies"    "[unmask e2e dl zip]"  "$IP" /dl/a.zip -H "Cookie: a=1; _bvd=$MARK; z=2" -H "$TAB"
untold 200 "a zip, no mark"                          "[unmask e2e dl zip]"  "$IP" /dl/a.zip -H "$TAB"
untold 200 "a zip, a mark in capitals"               "[unmask e2e dl zip]"  "$IP" /dl/a.zip -H "Cookie: _bvd=E2E82DLM" -H "$TAB"
untold 200 "a zip, an answer sent back as the mark" "[unmask e2e dl zip]"  "$IP" /dl/a.zip -H "Cookie: _bvd=a.$MARK" -H "$TAB"
untold 200 "a zip, asked for as an image"            "[unmask e2e dl zip]"  "$IP" /dl/a.zip "${M[@]}" -H 'Sec-Fetch-Dest: image'
untold 200 "a zip, by a fetch"                       "[unmask e2e dl zip]"  "$IP" /dl/a.zip "${M[@]}" -H 'Sec-Fetch-Dest: empty' -H 'Sec-Fetch-Mode: cors'
untold 200 "a zip, by HEAD"                          ""                     "$IP" /dl/a.zip "${M[@]}" -H "$TAB" -I

IP=203.0.113.121
untold 200 "a page"                                  "[unmask e2e dl page]" "$IP" /dl/page.html "${M[@]}" -H "$TAB"
untold 404 "a missing file"                          ""                     "$IP" /dl/none.zip "${M[@]}" -H "$TAB"
# The application behind the site.
told   a   "the application's attachment"            "[unmask e2e dl report]"   "$IP" /dl-app/report "${M[@]}" -H "$TAB"
untold 200 "the application's page"                  "[unmask e2e dl app page]" "$IP" /dl-app/page   "${M[@]}" -H "$TAB"
told   a   "a file the application hands to nginx"   "[unmask e2e dl note]"     "$IP" /dl-app/handed "${M[@]}" -H "$TAB"
untold 200 "the handed file, no mark"                "[unmask e2e dl note]"     "$IP" /dl-app/handed -H "$TAB"

# Reach: the line is one add_header at the http level.
IP=203.0.113.122
untold 200 "a location with an add_header of its own" "[unmask e2e dl zip]" "$IP" /dl-own/a.zip "${M[@]}" -H "$TAB"
assert_in "Cache-Control: private" "$(tr -d '\r' <"$hd")" "that location's own header is on the answer"
told   f   "the same location with the line"         "[unmask e2e dl zip]"  "$IP" /dl-line/a.zip "${M[@]}" -H "$TAB"
assert_in "Cache-Control: private" "$(tr -d '\r' <"$hd")" "its own header stays beside the cookie"
untold 200 "the same location with the line, a page" "[unmask e2e dl page]" "$IP" /dl-line/page.html "${M[@]}" -H "$TAB"
told   a   "a download the location's header makes"  "[unmask e2e dl note]" "$IP" /dl-forced/note.txt "${M[@]}" -H "$TAB"
untold 200 "that download, no mark"                  "[unmask e2e dl note]" "$IP" /dl-forced/note.txt -H "$TAB"

# A client that is challenged gets the challenge, and no word of a download:
# the file was not sent.
: >"$hd"; : >"$body"
curl -sk -A "$UA_CURL" -H "X-Forwarded-For: 203.0.113.123" -D "$hd" -o "$body" "${M[@]}" -H "$TAB" "${BASE_URL}/dl/a.zip"
assert_eq "-" "$(answers)" "a challenged client: nothing added"
assert_not_in "[unmask e2e dl zip]" "$(cat "$body")" "a challenged client: the file was not sent"

# What the challenge page is told of the visit, as nginx hands the request on.
# Asked as the client above, which is challenged.
by_user() {
    local ip=$1
    shift
    curl -sk -A "$UA_CURL" -H "X-Forwarded-For: $ip" -H "$TAB" "$@" "${BASE_URL}/dl/a.zip" |
        grep -o 'by_user: /\*__BY_USER__\*/[01]' | head -1
}
assert_eq 'by_user: /*__BY_USER__*/1' "$(by_user 203.0.113.124 -H 'Sec-Fetch-User: ?1')" \
    "a challenge after a link the visitor followed: the page is told"
assert_eq 'by_user: /*__BY_USER__*/0' "$(by_user 203.0.113.124)" \
    "a challenge with no word of who started the visit: the page is told so"
