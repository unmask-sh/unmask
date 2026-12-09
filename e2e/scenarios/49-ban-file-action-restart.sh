#!/bin/bash
# 49: the ban file's action column survives a daemon restart.
#
# The regression this pins (found on web1-jp, 2026-07-14): Manager.Start() writes
# the ban file immediately (initial flush), and flush() resolves every row whose
# action column is empty (= "inherit the source default") through EffectiveAction.
# main.go used to register the per-source action resolver ~100 lines AFTER
# Start(), so that first flush ran with no resolver installed and EffectiveAction
# fell back to its safe hard-ban default -- rewriting every inherit-action ban as
# "deny".  Result: on EVERY daemon restart (package upgrade, reboot, config
# reload) a honeypot ban the operator had configured as pow_then_captcha /
# captcha_only silently became a hard 403 with no way through, until some later
# ban add re-flushed the file.  Over-blocking, in production, invisibly.
#
# ban.restart_flush_test.go pins the ban package's contract; this pins the wiring
# order in cmd/unmask/main.go, which no Go test can reach.
#
# The ban is a real one, made the way the nginx module makes it: nginx flags a
# trap trip on the line it logs (hp=1) and the daemon's access-log reader bans
# the address.  In this harness nginx cannot write to the reader's socket (the
# socket is 0660 to the daemon's group, which the nginx container does not
# have), so no trip bans anyone and the scenarios can share addresses.  This
# one opens the socket for its own run and closes it again.
#
# Flow:
#   1. open the log socket (nginx_log.socket_mode "0666"), restart the daemon.
#   2. trip a honeypot through nginx -> the reader creates a REAL honeypot ban
#      whose action column is empty (the WordPress preset carries no per-rule
#      override); the database row is checked for that.
#   3. read the ban file the daemon wrote: the row must carry the INHERITED action
#      (pow_then_captcha, since honeypot.default_action is unset in config.yml).
#   4. restart the unmask container.
#   5. read the ban file again: the row must STILL carry pow_then_captcha.
#      Before the fix it came back as "deny" here.
#   6. put the config back, drop the ban, restart.
#
# Needs the docker e2e stack (it restarts the unmask container, edits its config
# and reads the file and the database from inside it); skips cleanly when the
# suite targets a remote BASE_URL.
set -u
DIR="$(cd "$(dirname "$0")/.." && pwd)"
. "$DIR/lib/env.sh"
. "$DIR/lib/assert.sh"
. "$DIR/lib/stack.sh"

COMPOSE="${COMPOSE:-$DIR/docker/docker-compose.yml}"
if ! command -v docker >/dev/null 2>&1 || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q unmask 2>/dev/null)" ] || \
   [ -z "$(docker compose -f "$COMPOSE" ps -q nginx 2>/dev/null)" ]; then
    log_skip "49-ban-file-action-restart needs the docker e2e stack (unmask + nginx containers) — skipped"
    exit 0
fi

# RFC 5737 test IP, distinct from every other scenario so no ban state bleeds.
BAN_IP=203.0.113.49
# The shipped default path.  Same string as the plugin's directive, but this is
# the ADMIN container's copy (nginx has its own; scenario 40 hand-writes that
# one), so the two scenarios never race.
BAN_FILE=/var/lib/unmask/nginx/banned.txt
# honeypot.default_action is unset in config.yml, so an inherit-action honeypot ban
# resolves to the chain default.
WANT_ACTION=pow_then_captcha
CFG=/etc/unmask/config.yml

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
ban_line() {
    # The ban file line for our IP, or "" when absent.  A ban from the log
    # carries the client's JA4 as well: "<ip>|<ja4>|<source>|<action>".
    admin_exec "grep '^${BAN_IP}|' '$BAN_FILE' 2>/dev/null | head -1" 2>/dev/null | tr -d '\r'
}
# db_sql <statement>: run it on the daemon's database and print the result --
# SQLite through the sqlite3 the e2e image carries, MariaDB (make
# e2e-docker-mariadb) through the client in the mariadb container, with
# docker-compose.mariadb.yml's account.  That container is not a service of
# the compose file the scenarios are handed, so it is found by the project's
# labels.
db_sql() {
    local c proj m
    c=$(docker compose -f "$COMPOSE" ps -q unmask)
    if docker exec "$c" grep -q '^  driver: mariadb' "$CFG" 2>/dev/null; then
        proj=$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$c")
        m=$(docker ps -q --filter "label=com.docker.compose.project=$proj" \
            --filter "label=com.docker.compose.service=mariadb" | head -1)
        [ -n "$m" ] || { log "db_sql: no mariadb container in project $proj"; return 1; }
        docker exec "$m" mariadb -N -B -uunmask -punmask unmask_e2e -e "$1"
    else
        docker exec --user root "$c" sqlite3 -cmd '.timeout 5000' /var/lib/unmask/unmask.sqlite "$1"
    fi
}
db_drop_ban() {
    db_sql "DELETE FROM unmask_ban WHERE ip='${BAN_IP}';" >/dev/null 2>&1
}

# Leave no ban behind, put the config back, bring the admin back if we stopped
# it, and preserve assert.sh's exit guard (a bare `trap ... EXIT` would shadow
# _e2e_exit_guard and silently swallow mid-scenario FAILs).  The row goes from
# the database before the restart, whose first write of the file then leaves
# it out.
ADMIN_STOPPED=0
MUTATED=0
cleanup() {
    local rc=$?
    if [ "$ADMIN_STOPPED" = "1" ]; then
        stack_start "$COMPOSE" || true
        wait_healthz_200 || { log_fail "cleanup: admin did not come back healthy"; rc=1; }
    fi
    if [ "$MUTATED" = "1" ]; then
        admin_exec "[ -f '$CFG.bak49' ] && mv '$CFG.bak49' '$CFG'" >/dev/null 2>&1 || true
    fi
    db_drop_ban || { log_fail "cleanup: could not drop the ban row for $BAN_IP"; rc=1; }
    if [ "$MUTATED" = "1" ]; then
        if stack_restart "$COMPOSE" && wait_healthz_200; then
            [ -z "$(ban_line)" ] || { log_fail "cleanup: the ban file still lists $BAN_IP after the restart"; rc=1; }
        else
            log_fail "cleanup: admin did not come back healthy with its own config"; rc=1
        fi
    fi
    if [ "$rc" -eq 0 ] && [ "${_E2E_FAILS:-0}" -gt 0 ]; then
        exit 1
    fi
    exit "$rc"
}
trap cleanup EXIT

# A row left by an earlier run would mask a real regression: it is dropped
# here, and the restart below writes the file without it.
if ! db_drop_ban; then
    log_fail "could not reach the daemon's database (sqlite3 in the unmask image, or the mariadb container)"
    exit 1
fi

# 1. Open the log socket to the nginx container's worker.  The setting changes
#    the socket's mode and nothing in the render, so nginx needs no reload: it
#    connects again on the next line it logs.
MUTATED=1
# The check reads the line after the log socket's path: the socket variant
# (docker-compose.socket.yml) gives the daemon's own socket a socket_mode of
# 0666 too, so the key alone would be found whatever the edit did.
admin_exec "cp '$CFG' '$CFG.bak49' && sed -i 's#^  socket_path: /run/unmask/log.sock\$#&\n  socket_mode: \"0666\"#' '$CFG' && grep -A1 '^  socket_path: /run/unmask/log.sock\$' '$CFG' | grep -q '^  socket_mode: \"0666\"\$'" \
    || { log_fail "could not open the log socket in $CFG (nginx_log.socket_path anchor moved?)"; exit 1; }
if ! stack_restart "$COMPOSE" || ! wait_healthz_200; then
    log_fail "admin did not come back with the log socket open (healthz $(healthz))"
    exit 1
fi
if [ -n "$(ban_line)" ]; then
    log_fail "the ban file lists $BAN_IP before the trip: the row was not dropped"
    exit 1
fi

# 2. Trip the honeypot: the module flags the trip, the reader bans the
#    address.  A bare request over HTTPS -- no Sec-Fetch-*, no Origin, no
#    Referer -- is the kind a trap bans (TripBannable).
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 -A "$UA_BROWSER" \
    -H "X-Forwarded-For: $BAN_IP" "${BASE_URL}/wp-login.php")
assert_eq 403 "$code" "the trap trip is challenged (403)"

# The reader adds the ban and flushes the file at once; the line reaches it
# as a datagram, so give it a moment.
line=""
for _ in $(seq 1 10); do
    line=$(ban_line)
    [ -n "$line" ] && break
    sleep 1
done
if [ -z "$line" ]; then
    log_fail "honeypot trip did not produce a ban file row for $BAN_IP (is honeypot.ban_file_path set in config.yml?  nginx's error log on the socket:)"
    docker compose -f "$COMPOSE" exec -T nginx sh -c 'grep "log.sock" /var/log/nginx/error.log 2>/dev/null | tail -3' 2>/dev/null | sed 's/^/        /'
    exit 1
fi
# The row the restart has to resolve: a honeypot ban that inherits the
# action.  One written with its action spelled out would pass the checks
# below whatever the restart did.
assert_eq 1 "$(db_sql "SELECT COUNT(*) FROM unmask_ban WHERE ip='${BAN_IP}' AND source='honeypot' AND action='';" 2>/dev/null | tr -d '\r')" \
    "the trip's ban is a honeypot row whose action column is empty (inherit)" || exit 1

# 3. Before the restart the row carries the inherited action.
assert_in "|honeypot|${WANT_ACTION}" "$line" \
    "fresh honeypot ban resolves to the inherited action (${WANT_ACTION})" || exit 1

# 4. Restart the unmask daemon -- this is the initial-flush path that used to
#    rewrite the row.
stack_stop "$COMPOSE" || { log_fail "could not stop the unmask container: the restart this checks did not happen"; exit 1; }
ADMIN_STOPPED=1
stack_start "$COMPOSE"
if ! wait_healthz_200; then
    log_fail "admin did not come back after restart (healthz $(healthz))"
    exit 1
fi
ADMIN_STOPPED=0
log "admin restarted (healthz 200)"

# 5. The regression: the row must NOT have been rewritten as a hard deny.
line=$(ban_line)
if [ -z "$line" ]; then
    log_fail "ban file row for $BAN_IP vanished across the restart"
    exit 1
fi
assert_not_in "|honeypot|deny" "$line" \
    "restart must NOT rewrite an inherit-action honeypot ban as a hard deny (over-block regression)"
assert_in "|honeypot|${WANT_ACTION}" "$line" \
    "ban file still carries the operator's configured action after a restart (${WANT_ACTION})"
