#!/bin/bash
# 87: what an AI crawler read is counted, from nginx's log line to the table.
#
# The admin's "read by AI" page answers how often a page went out to an AI,
# and whether anybody came from one.  Neither is an event: a crawler that is
# let through leaves nothing but its access-log line.  The Go tests hold each
# end -- nginx writes the fields (nginxconf's TestNginxLogsWhatAnAIReadAndWhomItSent),
# the reader counts a line (nginxlog/ai_reads_test.go), the page adds up the
# rows (dashboard, handlers, e2e/ui/ai-reads.test.js).  This asks the whole
# way of the real stack:
#
#   - GPTBot from the addresses OpenAI publishes reads a page twice
#                                    -> 2 page reads, the page in the list
#   - it asks for robots.txt, a file, a page that is gone
#                                    -> counted as those, no page read
#   - the name GPTBot from another address, at a protected path and elsewhere
#                                    -> somebody else's requests (spoof): one
#                                       held, one answered, no page listed
#   - a crawler whose company publishes no addresses (Diffbot)
#                                    -> a page read, under its name alone
#   - a visitor who opened a link in ChatGPT, and two pages more
#                                    -> one person, the page they opened first,
#                                       and nowhere the address they came from
#
# In this harness nginx cannot write to the reader's socket (see config.yml),
# so the scenario opens it for its own run, as 49 does, and closes it again.
# The daemon writes its counts once a minute and once more when it stops; the
# restart that puts the config back is what writes them here.
#
# Needs the docker e2e stack (it restarts the daemon and reads its database).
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
    log_skip "87-ai-reads needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi

CFG=/etc/unmask/config.yml
M="air$$"
IP_PRETENDER=203.0.113.87
IP_DIFFBOT=203.0.113.88
IP_VISITOR=203.0.113.89
UA_DIFFBOT='Mozilla/5.0 (compatible; Diffbot/0.1; +http://www.diffbot.com)'
# A visitor counts once in 24 hours, by address and User-Agent: another one
# every run, so that the scenario can run again on the same stack.
UA_VISITOR="${UA_BROWSER/Chrome\/120.0/Chrome\/120.0.$$.0}"

# An address of GPTBot's, from the list the build carries: every hub of the
# e2e config is dead, so that is the list the daemon judges by.
IP_GPTBOT=$(python3 - "$DIR/../admin/assets/iprange/gptbot.json" <<'PY'
import ipaddress, json, sys
for p in json.load(open(sys.argv[1]))["prefixes"]:
    if "ipv4Prefix" in p:
        print(ipaddress.ip_network(p["ipv4Prefix"])[1])
        break
PY
)
if [ -z "$IP_GPTBOT" ]; then
    log_fail "found no IPv4 range in admin/assets/iprange/gptbot.json"
    exit 1
fi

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
# db_sql <statement>: run it on the daemon's database and print the result
# (SQLite, or the mariadb container of `make e2e-docker-mariadb`), as 49 does.
db_sql() {
    local c proj m
    c=$(docker compose -f "$COMPOSE" ps -q unmask)
    if docker exec "$c" grep -q '^  driver: mariadb' "$CFG" 2>/dev/null; then
        proj=$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$c")
        m=$(docker ps -q --filter "label=com.docker.compose.project=$proj" \
            --filter "label=com.docker.compose.service=mariadb" | head -1)
        [ -n "$m" ] || { log "db_sql: no mariadb container in project $proj"; return 1; }
        docker exec "$m" mariadb -N -B -uunmask -punmask unmask_e2e -e "$1" | tr -d '\r'
    else
        docker exec --user root "$c" sqlite3 -separator ' ' -cmd '.timeout 5000' /var/lib/unmask/unmask.sqlite "$1" | tr -d '\r'
    fi
}
# counts <crawler> <ident>: page reads, files, robots.txt, missing, held, and
# all the rest together.
counts() {
    db_sql "SELECT COALESCE(SUM(page_reads),0), COALESCE(SUM(files),0), COALESCE(SUM(robots),0), COALESCE(SUM(missing),0), COALESCE(SUM(held),0), COALESCE(SUM(sitemaps+unchanged+moved+other),0) FROM unmask_ai_read_hourly WHERE crawler='$1' AND ident='$2';" | tr '\t' ' '
}
# grew "<before>" "<after>" -> how much each figure of counts grew.
grew() {
    # shellcheck disable=SC2086
    set -- $1 $2
    echo "$(($7 - $1)) $(($8 - $2)) $(($9 - $3)) $((${10} - $4)) $((${11} - $5)) $((${12} - $6))"
}

MUTATED=0
cleanup() {
    local rc=$?
    if [ "$MUTATED" = 1 ]; then
        admin_exec "[ -f '$CFG.bak87' ] && mv '$CFG.bak87' '$CFG'" >/dev/null 2>&1 || true
        if ! stack_restart "$COMPOSE" || ! wait_healthz_200; then
            log_fail "cleanup: the daemon did not come back healthy with its own config"; rc=1
        fi
    fi
    if [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ]; then
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT

# 1. Open the log socket to the nginx container's worker (see 49).
MUTATED=1
admin_exec "cp '$CFG' '$CFG.bak87' && sed -i 's#^  socket_path: /run/unmask/log.sock\$#&\n  socket_mode: \"0666\"#' '$CFG' && grep -A1 '^  socket_path: /run/unmask/log.sock\$' '$CFG' | grep -q '^  socket_mode: \"0666\"\$'" \
    || { log_fail "could not open the log socket in $CFG (nginx_log.socket_path anchor moved?)"; exit 1; }
if ! stack_restart "$COMPOSE" || ! wait_healthz_200; then
    log_fail "the daemon did not come back with the log socket open (healthz $(healthz))"
    exit 1
fi
gptbot0=$(counts GPTBot range); spoof0=$(counts GPTBot spoof); diffbot0=$(counts Diffbot claim)
if [ -z "$gptbot0" ] || [ -z "$spoof0" ] || [ -z "$diffbot0" ]; then
    log_fail "could not read unmask_ai_read_hourly"
    exit 1
fi

# 2. The requests.
get() { # <label> <status wanted> <address> <user agent> <path> [curl args]
    local label="$1" want="$2" ip="$3" ua="$4" path="$5"; shift 5
    assert_eq "$want" "$(curl -sk -A "$ua" -H "X-Forwarded-For: $ip" -o /dev/null -w '%{http_code}' --max-time 10 "$@" "${BASE_URL}${path}")" "$label"
}
get "GPTBot from OpenAI's addresses reads a page"            200 "$IP_GPTBOT"    "$UA_GPTBOT"  "/$M-read?from=a"
get "GPTBot reads it again"                                  200 "$IP_GPTBOT"    "$UA_GPTBOT"  "/$M-read?from=b"
get "GPTBot asks for robots.txt"                             200 "$IP_GPTBOT"    "$UA_GPTBOT"  "/robots.txt"
get "GPTBot asks for a file"                                 200 "$IP_GPTBOT"    "$UA_GPTBOT"  "/dl/a.zip"
get "GPTBot asks for a page that is gone"                    404 "$IP_GPTBOT"    "$UA_GPTBOT"  "/pub/$M-gone.html"
get "the name GPTBot from elsewhere, at a protected path"    403 "$IP_PRETENDER" "$UA_GPTBOT"  "/login/$M-held"
get "the name GPTBot from elsewhere, at a page"              200 "$IP_PRETENDER" "$UA_GPTBOT"  "/pub/readme.txt?$M"
get "Diffbot reads a page"                                   200 "$IP_DIFFBOT"   "$UA_DIFFBOT" "/$M-common"
get "a visitor opens a link in ChatGPT"                      200 "$IP_VISITOR"   "$UA_VISITOR" "/$M-visit?utm_source=chatgpt.com" -H 'Sec-Fetch-Dest: document' -H 'Referer: https://chatgpt.com/'
get "the visitor goes back and opens another"                200 "$IP_VISITOR"   "$UA_VISITOR" "/$M-visit-more" -H 'Sec-Fetch-Dest: document' -H 'Referer: https://chatgpt.com/'
get "the visitor reads on within the site"                   200 "$IP_VISITOR"   "$UA_VISITOR" "/$M-visit-on" -H 'Sec-Fetch-Dest: document' -H "Referer: ${BASE_URL}/$M-visit"

# 3. The config put back, and the restart that writes the counts.  The lines
#    are datagrams: the reader is given a moment to take the last one.
sleep 2
admin_exec "mv '$CFG.bak87' '$CFG'" || { log_fail "could not put $CFG back"; exit 1; }
if ! stack_restart "$COMPOSE" || ! wait_healthz_200; then
    log_fail "the daemon did not come back after the restart (healthz $(healthz))"
    exit 1
fi
MUTATED=0

# 4. What the tables say: page reads, files, robots.txt, missing, held, rest.
if ! assert_eq "2 1 1 1 0 0" "$(grew "$gptbot0" "$(counts GPTBot range)")" \
    "GPTBot: 2 page reads, a file, robots.txt, a page that is gone"; then
    log "nginx's error log on the socket, and its last lines for this run:"
    docker compose -f "$COMPOSE" exec -T nginx sh -c "grep 'log.sock' /var/log/nginx/error.log 2>/dev/null | tail -3; grep -hF -- '$M' /var/log/nginx/unmask-decisions.log 2>/dev/null | tail -8" 2>/dev/null | sed 's/^/        /'
fi
assert_eq "1 0 0 0 1 0" "$(grew "$spoof0" "$(counts GPTBot spoof)")" \
    "the name from elsewhere: one answered, one held, both somebody else's"
assert_eq "1 0 0 0 0 0" "$(grew "$diffbot0" "$(counts Diffbot claim)")" \
    "Diffbot: a page read under its name alone"
assert_eq "/$M-common Diffbot 1;/$M-read GPTBot 2;" \
    "$(db_sql "SELECT path, crawler, SUM(cnt) FROM unmask_ai_page_daily WHERE path LIKE '/$M-%' OR path LIKE '/pub/$M%' OR path LIKE '/login/$M%' GROUP BY path, crawler ORDER BY path;" | tr '\t' ' ' | tr '\n' ';')" \
    "the pages read, without their query, and no other"
assert_eq "0" "$(db_sql "SELECT COUNT(*) FROM unmask_ai_page_daily WHERE path LIKE '/pub/%';")" \
    "the page the pretender got is in no list"
assert_eq "chatgpt 1 16" \
    "$(db_sql "SELECT service, cnt, LENGTH(visitor) FROM unmask_ai_visit_hourly WHERE path LIKE '/$M-%';" | tr '\t' ' ')" \
    "ChatGPT sent one person, kept as a digest"
assert_eq "/$M-visit" "$(db_sql "SELECT path FROM unmask_ai_visit_hourly WHERE path LIKE '/$M-%';")" \
    "the page they opened first"
