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
# is made anew).  The files nginx started without, on the configuration from
# before (25-unmask-accepted.sh), are such a change.
#
# Executed (not sourced) by the stock entrypoint before nginx starts; it
# forks the watcher into the background and returns immediately.  Polling
# rather than inotify: the official image has no inotify tools, and a
# checksum of ~200KB every few seconds is nothing.
#
# UNMASK_AUTORELOAD=0 turns it off.
case "${UNMASK_AUTORELOAD:-1}" in 0|false|no|off) exit 0 ;; esac

. /usr/share/unmask/gateway-includes.sh
INTERVAL="${UNMASK_AUTORELOAD_INTERVAL:-3}"
RETRY="${UNMASK_AUTORELOAD_RETRY:-30}"
case "$RETRY" in *[!0-9]*|0?*) RETRY=30 ;; esac # "30s", and "08", would end the watcher where it is added to a time

(
    last=$(unmask_rendered_sig)
    due=0 # the time of the next try of a change that did not go in; 0: none
    said=""
    if [ -s "$UNMASK_REFUSED" ]; then due=1 said=$(cat "$UNMASK_REFUSED"); fi
    # Let nginx come up before the first comparison could ever fire.
    sleep 5
    echo "unmask-autoreload: watching the rendered includes in /etc/unmask (every ${INTERVAL}s; UNMASK_AUTORELOAD=0 disables)"
    while :; do
        sleep "$INTERVAL"
        [ ! -f "$UNMASK_ASIDE" ] || continue # nginx is starting, on the copies
        cur=$(unmask_rendered_sig)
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
            nxt=$(unmask_rendered_sig)
            [ "$nxt" = "$cur" ] && break
            cur=$nxt
            settle=$((settle+1))
            [ "$settle" -ge 15 ] && break
        done
        last=$cur
        # The nginx-local includes follow the admin's: an upstream set (or
        # cleared) in settings > Gateway switches between the admin's
        # location and this container's environment.
        if [ -f /etc/nginx/unmask-gateway-location.inc ]; then
            unmask_gateway_includes
            # settings > Gateway > listen changed (both / :80 only / :443
            # only): a different template, rendered again by the stock
            # envsubst step, then the reload below opens or closes :443.
            if unmask_gateway_template; then
                /docker-entrypoint.d/20-envsubst-on-templates.sh >/dev/null 2>&1 && echo "unmask-autoreload: gateway now listens on $UNMASK_GATEWAY_LISTEN"
            fi
        fi
        if why=$(nginx -t 2>&1); then
            unmask_refused ""
            if nginx -s reload 2>/dev/null; then
                echo "unmask-autoreload: includes changed, nginx reloaded"
                due=0 said=""
                unmask_accepted_keep "$cur"
                continue
            fi
            why="the reload signal failed (is nginx up yet?)"
        else
            why=$(unmask_nginx_words "$why")
            unmask_refused "$why"
        fi
        due=$(($(date +%s) + RETRY))
        [ "$why" = "$said" ] && continue
        said=$why
        printf 'unmask-autoreload: includes changed and not loaded; the running config stays, next try in %ss: %s\n' "$RETRY" "$why" >&2
    done
) &
