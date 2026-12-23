#!/bin/sh
# Auto-reload for the unmask nginx image.
#
# The unmask container renders the nginx includes into the shared /etc/unmask
# volume whenever settings change; on a host the operator then reloads
# nginx, but a container cannot be signalled from another container.  So
# this watches the rendered files and reloads nginx itself when their
# content changes -- after `nginx -t`, so a broken render is logged and
# skipped while the running config stays up.  A change that did not go in is
# tried again every RETRY seconds, with no further word until the reason is
# another: what refused it may be gone by then (an upstream named by its
# container, which nginx looks up as it reads the file, while that container
# is made anew).
#
# Executed (not sourced) by the stock entrypoint before nginx starts; it
# forks the watcher into the background and returns immediately.  Polling
# rather than inotify: the official image has no inotify tools, and a
# checksum of ~200KB every few seconds is nothing.
#
# UNMASK_AUTORELOAD=0 turns it off.
case "${UNMASK_AUTORELOAD:-1}" in 0|false|no|off) exit 0 ;; esac

WATCH="/etc/unmask/http.inc /etc/unmask/upstream.conf /etc/unmask/server.inc /etc/unmask/protect.inc /etc/unmask/forward-auth-lbtrust.conf /etc/unmask/community-bans-ip.map /etc/unmask/community-bans-ja4.map /etc/unmask/community-bans-ipja4.map /etc/unmask/gateway-server.inc /etc/unmask/gateway-tls.inc /etc/unmask/gateway-acme.inc /etc/unmask/gateway-vhosts.inc /etc/unmask/gateway-location.inc /etc/unmask/gateway-proxies.inc"
INTERVAL="${UNMASK_AUTORELOAD_INTERVAL:-3}"
RETRY="${UNMASK_AUTORELOAD_RETRY:-30}"
case "$RETRY" in *[!0-9]*|0?*) RETRY=30 ;; esac # "30s", and "08", would end the watcher where it is added to a time

sig() {
    # Content signature over the files that exist; a missing file simply
    # contributes nothing, so a first render appearing later is a change.
    # The certificate files the gateway is configured with (settings >
    # Gateway > files) are watched too, so a renewal mounted in from the
    # host is picked up without anyone reloading by hand.
    certs=""
    [ -f /etc/unmask/gateway-vhosts.inc ] && certs=$(sed -n 's/^[[:space:]]*ssl_certificate\(_key\)\?[[:space:]]\+\([^;$]*\);.*/\2/p' /etc/unmask/gateway-vhosts.inc)
    for f in $WATCH $certs; do [ -f "$f" ] && cat "$f"; done | md5sum | cut -d' ' -f1
}

(
    last=$(sig)
    due=0 # the time of the next try of a change that did not go in; 0: none
    said=""
    # Let nginx come up before the first comparison could ever fire.
    sleep 5
    echo "unmask-autoreload: watching the rendered includes in /etc/unmask (every ${INTERVAL}s; UNMASK_AUTORELOAD=0 disables)"
    while :; do
        sleep "$INTERVAL"
        cur=$(sig)
        if [ "$cur" = "$last" ]; then
            [ "$due" -gt 0 ] && [ "$(date +%s)" -ge "$due" ] || continue
        fi
        # A render writes several files over a moment (a hub sync in the
        # same run can stretch that to seconds): wait until the signature
        # holds still for a poll before acting, so no decision (template,
        # includes, nginx -t) is taken on a half-written set.
        settle=0
        while :; do
            sleep 2
            nxt=$(sig)
            [ "$nxt" = "$cur" ] && break
            cur=$nxt
            settle=$((settle+1))
            [ "$settle" -ge 15 ] && break
        done
        last=$cur
        # The nginx-local includes follow the admin's: an upstream set (or
        # cleared) in settings > Gateway switches between the admin's
        # location and this container's environment.
        if [ -f /usr/share/unmask/gateway-includes.sh ] && [ -f /etc/nginx/unmask-gateway-location.inc ]; then
            . /usr/share/unmask/gateway-includes.sh
            unmask_gateway_includes
            # settings > Gateway > listen changed (both / :80 only / :443
            # only): a different template, rendered again by the stock
            # envsubst step, then the reload below opens or closes :443.
            if unmask_gateway_template; then
                /docker-entrypoint.d/20-envsubst-on-templates.sh >/dev/null 2>&1 && echo "unmask-autoreload: gateway now listens on $UNMASK_GATEWAY_LISTEN"
            fi
        fi
        if why=$(nginx -t 2>&1) && why="the reload signal failed (is nginx up yet?)" && nginx -s reload 2>/dev/null; then
            echo "unmask-autoreload: includes changed, nginx reloaded"
            due=0 said=""
            continue
        fi
        due=$(($(date +%s) + RETRY))
        # nginx puts the time and its pid before each line of its own.
        why=$(printf '%s\n' "$why" | tail -3 | sed 's/^[0-9/]* [0-9:]* \(\[[a-z]*\]\) [0-9#]*: /\1 /')
        [ "$why" = "$said" ] && continue
        said=$why
        printf 'unmask-autoreload: includes changed and not loaded; the running config stays, next try in %ss:\n%s\n' "$RETRY" "$why" >&2
    done
) &
