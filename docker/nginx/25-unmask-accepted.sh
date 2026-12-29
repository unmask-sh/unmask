#!/bin/sh
# Asks nginx, before it starts, whether it takes the configuration rendered
# from the settings, and has it start with the one it accepted last where it
# does not (gateway-includes.sh says why, and where the copies are).
#
# The settings saved since are not in effect then: the log says so and why,
# and the admin does on every page.  30-unmask-autoreload.sh goes on trying the
# rendered files, so a setting put right in the admin is loaded without another
# restart; with UNMASK_AUTORELOAD=0 it takes a reload by hand, as every change
# does there.
#
# Executed by the stock entrypoint after its envsubst step has written the
# gateway's file into conf.d, and before the watcher and nginx.  A container
# with a conf.d of one's own (UNMASK_GATEWAY=0) starts as it always did: which
# of its files name unmask's is not known here.
. /usr/share/unmask/gateway-includes.sh
rm -f "$UNMASK_ASIDE"
unmask_refused "" # said of the last start
[ -f "$UNMASK_GATEWAY_CONF" ] && [ -f /etc/nginx/unmask-gateway-location.inc ] || exit 0

# The daemon is up by now and may be writing the files nginx reads here: what
# nginx says of them counts where they stayed the same meanwhile.
for try in 1 2 3 4 5; do
    sig=$(unmask_rendered_sig)
    if why=$(nginx -t 2>&1); then
        why=""
        unmask_accepted_keep "$sig" && break
    else
        why=$(unmask_nginx_words "$why")
        [ "$(unmask_rendered_sig)" = "$sig" ] && break
    fi
    sleep 1
done
[ -n "$why" ] || exit 0
[ -f "$UNMASK_ACCEPTED/unmask-gateway.conf" ] || exit 0 # nginx says it itself, as it ends

if ! { mv -f "$UNMASK_GATEWAY_CONF" "$UNMASK_ASIDE" && cp "$UNMASK_ACCEPTED/unmask-gateway.conf" "$UNMASK_GATEWAY_CONF" && nginx -t >/dev/null 2>&1; }; then
    mv -f "$UNMASK_ASIDE" "$UNMASK_GATEWAY_CONF"
    echo "unmask-gateway: nginx refuses the configuration rendered from the settings, and the one it accepted last as well" >&2
    exit 0
fi
case "${UNMASK_AUTORELOAD:-1}" in
    0|false|no|off) ;; # no watcher to take it back
    *) unmask_refused "$why" ;;
esac
echo "unmask-gateway: nginx refuses the configuration rendered from the settings, and starts with the one it accepted last ($(date -u -r "$UNMASK_ACCEPTED/unmask-gateway.conf" '+%Y-%m-%d %H:%M UTC')).  What was saved since is not in effect: $why" >&2

# nginx reads its configuration once, before it writes its pid.  From then on
# the gateway's file is the one for the rendered files again: it is what a
# reload is to read, the watcher's or one by hand.
pid=$(sed -n 's/^[[:space:]]*pid[[:space:]]\{1,\}\([^;]*\);.*/\1/p' /etc/nginx/nginx.conf | head -n 1)
pid=${pid:-/run/nginx.pid}
rm -f "$pid" # of the last start
(
    i=0
    while [ ! -s "$pid" ] && [ "$i" -lt 600 ]; do sleep 0.1; i=$((i + 1)); done
    mv -f "$UNMASK_ASIDE" "$UNMASK_GATEWAY_CONF"
) &
