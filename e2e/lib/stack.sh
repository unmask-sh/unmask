# Stopping and starting the daemon's container from a scenario, and having
# nginx read what the daemon rendered.
#
# The scenarios that restart the daemon used to send docker's output to
# /dev/null and then wait for healthz.  When the start itself failed -- docker
# could not bring the container up -- the daemon never ran, the wait ran out,
# and the only thing on record was "did not come back" a minute later.  These
# keep what docker said, and try a start that docker refused once more: that
# is the stack's trouble, not what the scenario is there to test.  A container
# that was started and then went away is not retried -- that is the daemon's
# doing, and the scenario is right to fail on it.
#
# Sourced after assert.sh (log).

# stack_stop <compose file>
stack_stop() {
    local out t0=$SECONDS
    if ! out=$(docker compose -f "$1" stop unmask 2>&1); then
        log "docker compose stop unmask failed: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
        return 1
    fi
    [ $((SECONDS - t0)) -lt 8 ] || log "docker compose stop unmask took $((SECONDS - t0))s (the daemon did not leave on SIGTERM?)"
    return 0
}

# stack_start <compose file>: 0 when docker started the container.
stack_start() {
    local out i
    for i in 1 2 3; do
        if out=$(docker compose -f "$1" start unmask 2>&1); then
            return 0
        fi
        log "docker compose start unmask failed (attempt $i of 3): $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
        [ "$i" -lt 3 ] && sleep 2
    done
    return 1
}

# stack_restart <compose file>: stop, then start.  A stop that failed is not
# followed by a start: what a caller checks after a restart would then be
# checked against the daemon that was never stopped.
stack_restart() {
    stack_stop "$1" || return 1
    stack_start "$1"
}

# stack_workers <compose file>: nginx's workers that take requests, one to a
# line.  One that was told to leave says so in its title.
stack_workers() {
    # shellcheck disable=SC2016  # for the container's shell
    docker compose -f "$1" exec -T nginx sh -c '
        for f in /proc/[0-9]*/cmdline; do
            t=$(tr "\0" " " <"$f") || continue
            case "$t" in
                "nginx: worker process is shutting down"*) ;;
                "nginx: worker process"*) echo "$f" ;;
            esac
        done' 2>/dev/null | tr -d '\r'
}

# stack_reload <compose file>: have nginx read its configuration again, and
# come back when only workers that run on it are left to take a request.  The
# scenarios gave it a second: on a busy host nginx is still reading by then,
# and what came next was answered on the configuration before.
stack_reload() {
    local old now i
    old=$(stack_workers "$1")
    [ -n "$old" ] || { log "no nginx worker found before the reload"; return 1; }
    docker compose -f "$1" exec -T nginx /usr/sbin/nginx -c /etc/nginx/nginx.conf -s reload >/dev/null 2>&1 \
        || { log "nginx -s reload failed"; return 1; }
    for i in $(seq 1 60); do
        now=$(stack_workers "$1")
        if [ -n "$now" ] && ! printf '%s\n' "$now" | grep -qxF -- "$old"; then
            return 0
        fi
        sleep 1
    done
    log "the workers of before the reload still take requests after $i tries: $(docker compose -f "$1" exec -T nginx \
        sh -c 'grep "\[emerg\]" /var/log/nginx/error.log 2>/dev/null | tail -1' 2>/dev/null | cut -c1-300)"
    return 1
}
