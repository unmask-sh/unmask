#!/bin/sh
# Shared by 10-unmask-gateway.envsh, 25-unmask-accepted.sh (start) and
# 30-unmask-autoreload.sh (every change of the rendered includes).
#
# It writes the two nginx-local includes the gateway servers use, choosing
# between what the admin rendered (settings > Gateway) and this container's
# environment.
#
#   /etc/nginx/unmask-gateway-location.inc  the proxy location
#     - the admin's /etc/unmask/gateway-location.inc when it names an
#       upstream (settings > Gateway > upstream)
#     - else a block built from UNMASK_UPSTREAM (the 0.1.37 way)
#     - else a notice pointing at settings > Gateway
#   /etc/nginx/unmask-gateway-proxies.inc   set_real_ip_from for a balancer
#     - the admin's /etc/unmask/gateway-proxies.inc when it lists ranges
#     - else built from UNMASK_TRUSTED_PROXIES
#
# It also leaves /run/unmask/gateway-nginx.status for the admin, so the tab
# can say what an empty field falls back to, and the pages what nginx has
# against a configuration it does not load.
#
# And it keeps the configuration nginx accepted last, for a start with one it
# refuses.  A running nginx stays on what it has when it is told to load
# files it does not take; one that starts has nothing to stay on.  An upstream
# whose name cannot be looked up is enough: the site stayed up until the
# container was restarted, or made anew for an update, and then neither the
# site came back nor the admin, where the setting is put right.
#
#   /etc/unmask/nginx-accepted/  copies of the rendered files, of the two
#     includes above and of the gateway's file in conf.d, naming one another
#     where the originals do.  In the volume: an update makes the container
#     anew.  Certificates are not copied, the files name them where they are.
#   /etc/nginx/unmask-gateway.conf.rendered  the gateway's file in conf.d,
#     put aside while nginx starts with its copy.
#   /etc/nginx/unmask-refused  what nginx has against the rendered files,
#     as long as it has not taken them.

# Every file the unmask daemon renders that nginx reads in a gateway.
UNMASK_RENDERED="/etc/unmask/http.inc /etc/unmask/upstream.conf /etc/unmask/server.inc /etc/unmask/protect.inc /etc/unmask/forward-auth-lbtrust.conf /etc/unmask/community-bans-ip.map /etc/unmask/community-bans-ja4.map /etc/unmask/community-bans-ipja4.map /etc/unmask/gateway-server.inc /etc/unmask/gateway-tls.inc /etc/unmask/gateway-acme.inc /etc/unmask/gateway-vhosts.inc /etc/unmask/gateway-location.inc /etc/unmask/gateway-proxies.inc"
UNMASK_GATEWAY_CONF="${NGINX_ENVSUBST_OUTPUT_DIR:-/etc/nginx/conf.d}/unmask-gateway.conf"
UNMASK_ACCEPTED=/etc/unmask/nginx-accepted
UNMASK_ASIDE=/etc/nginx/unmask-gateway.conf.rendered
UNMASK_REFUSED=/etc/nginx/unmask-refused

# unmask_gateway_template: pick the gateway template for what settings >
# Gateway > listen says (markers in gateway-vhosts.inc): both servers, :80
# only (no https here), or :443 only.  Returns 0 when the choice changed
# (the caller re-runs envsubst), 1 when it did not.
unmask_gateway_template() {
    vh=/etc/unmask/gateway-vhosts.inc
    src=/usr/share/unmask/gateway.conf.template
    UNMASK_GATEWAY_LISTEN=":80+:443"
    UNMASK_GATEWAY_TLS=files
    grep -q 'acme_certificate' "$vh" 2>/dev/null && UNMASK_GATEWAY_TLS=ACME
    if grep -q '^# unmask-gateway-tls: none' "$vh" 2>/dev/null; then
        src=/usr/share/unmask/gateway-http.conf.template
        UNMASK_GATEWAY_LISTEN=":80"
        UNMASK_GATEWAY_TLS=none
    elif grep -q '^# unmask-gateway-http: none' "$vh" 2>/dev/null; then
        src=/usr/share/unmask/gateway-https.conf.template
        UNMASK_GATEWAY_LISTEN=":443"
    fi
    dst=/etc/nginx/templates/unmask-gateway.conf.template
    mkdir -p /etc/nginx/templates
    if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
        return 1
    fi
    cp "$src" "$dst"
    return 0
}

unmask_gateway_includes() {
    adm_loc=/etc/unmask/gateway-location.inc
    adm_prx=/etc/unmask/gateway-proxies.inc
    loc_src=none
    if [ -f "$adm_loc" ] && ! grep -q '^# unmask-gateway-upstream: none' "$adm_loc"; then
        loc_src=admin
        printf '# written by gateway-includes.sh: the daemon-rendered location\ninclude %s;\n' "$adm_loc" > /etc/nginx/unmask-gateway-location.inc
    elif [ -n "${UNMASK_UPSTREAM:-}" ]; then
        loc_src=env
        cat > /etc/nginx/unmask-gateway-location.inc <<LOCATION
# written by gateway-includes.sh from UNMASK_UPSTREAM (settings > Gateway >
# upstream is empty)
location / {
    include /etc/unmask/protect.inc;
    proxy_pass ${UNMASK_UPSTREAM};
    proxy_http_version 1.1;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
    proxy_ssl_server_name on;
    proxy_ssl_name \$host;
    proxy_set_header Host              \$host;
    proxy_set_header X-Real-IP         \$remote_addr;
    proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto \$unmask_gw_xfp;
    proxy_set_header Upgrade           \$http_upgrade;
    proxy_set_header Connection        \$connection_upgrade;
}
LOCATION
    else
        cat > /etc/nginx/unmask-gateway-location.inc <<'LOCATION'
# written by gateway-includes.sh: no upstream configured yet (settings >
# Gateway > upstream, or UNMASK_UPSTREAM on this container)
location / {
    include /etc/unmask/protect.inc;
    default_type text/html;
    return 503 '<!doctype html><meta charset="utf-8"><title>unmask gateway</title><body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;line-height:1.5"><h1>unmask gateway: no upstream yet</h1><p>This gateway is up, but nothing tells it where your site is. Open <a href="/unmask/admin/">the admin</a> and set the upstream under <b>Settings &rarr; Gateway</b> (for example <code>http://host.docker.internal:8080</code> for a server on this host).</p></body>';
}
LOCATION
    fi
    {
        printf '# written by gateway-includes.sh\n'
        trusted=""
        if [ -f "$adm_prx" ] && ! grep -q '^# unmask-gateway-proxies: none' "$adm_prx"; then
            printf 'include %s;\n' "$adm_prx"
            trusted=" (settings > Network: trusted LB / CDN)"
        else
            for cidr in ${UNMASK_TRUSTED_PROXIES:-}; do
                case "$cidr" in
                    *[!0-9a-fA-F:./]*) echo "unmask-gateway: ignoring UNMASK_TRUSTED_PROXIES entry '$cidr' (not an address or CIDR)" >&2; continue ;;
                esac
                trusted="$trusted $cidr"
                printf 'set_real_ip_from %s;\n' "$cidr"
            done
            [ -n "$trusted" ] && printf 'real_ip_header X-Forwarded-For;\nreal_ip_recursive on;\n'
        fi
    } > /etc/nginx/unmask-gateway-proxies.inc
    UNMASK_GATEWAY_LOCATION_SOURCE=$loc_src
    UNMASK_GATEWAY_TRUSTED=$trusted
    # For the admin's Gateway tab (best effort: /run/unmask is the shared
    # socket volume; a module-only container may not have it).
    if [ -d /run/unmask ]; then
        {
            printf 'location_source=%s\n' "$loc_src"
            printf 'upstream_env=%s\n' "${UNMASK_UPSTREAM:-}"
            printf 'server_name_env=%s\n' "${UNMASK_SERVER_NAME:-}"
            printf 'trusted_proxies_env=%s\n' "${UNMASK_TRUSTED_PROXIES:-}"
            printf 'nginx_version=%s\n' "$(nginx -v 2>&1 | sed 's,.*nginx/,,')"
            [ ! -s "$UNMASK_REFUSED" ] || printf 'refused=%s\n' "$(cat "$UNMASK_REFUSED")"
        } > /run/unmask/gateway-nginx.status.tmp 2>/dev/null && mv -f /run/unmask/gateway-nginx.status.tmp /run/unmask/gateway-nginx.status 2>/dev/null
    fi
}

# unmask_rendered_sig: a signature over what is in the rendered files that
# exist; a missing one simply contributes nothing, so a first render that
# appears later is a change.  The certificate files the gateway is configured
# with (settings > Gateway > files) count too: a renewal mounted in from the
# host is one.
unmask_rendered_sig() {
    certs=""
    [ -f /etc/unmask/gateway-vhosts.inc ] && certs=$(sed -n 's/^[[:space:]]*ssl_certificate\(_key\)\?[[:space:]]\+\([^;$]*\);.*/\2/p' /etc/unmask/gateway-vhosts.inc)
    for f in $UNMASK_RENDERED $certs; do [ -f "$f" ] && cat "$f"; done | md5sum | cut -d' ' -f1
}

# unmask_nginx_words <what a failed nginx -t printed>: the line that says why.
# nginx prints it to its log, which puts the time and the pid before it, and
# to the terminal, and "test failed" after both.
unmask_nginx_words() {
    said=$(printf '%s\n' "$1" | sed 's/^nginx: //; s/^[0-9/]* [0-9:]* \(\[[a-z]*\]\) [0-9#]*: /\1 /')
    line=$(printf '%s\n' "$said" | grep -E '^\[(emerg|alert|crit|error)\]' | tail -n 1)
    [ -n "$line" ] || line=$(printf '%s\n' "$said" | tail -n 1)
    printf '%s\n' "${line:-nginx -t failed and gave no reason}" | cut -c1-500
}

# unmask_refused [words]: nginx refuses the rendered files, and why; without
# words, it took them.
unmask_refused() {
    if [ -n "${1:-}" ]; then printf '%s\n' "$1" > "$UNMASK_REFUSED"; else rm -f "$UNMASK_REFUSED"; fi
    status=/run/unmask/gateway-nginx.status
    [ -f "$status" ] || return 0
    {
        grep -v '^refused=' "$status"
        [ -z "${1:-}" ] || printf 'refused=%s\n' "$1"
    } > "$status.tmp" 2>/dev/null && mv -f "$status.tmp" "$status" 2>/dev/null
}

# unmask_accepted_keep <signature>: nginx took the rendered files, and they
# become the copies.  The signature is the one from before nginx was asked:
# files written since are not the ones it took.  The copies stay what they were
# then, and it returns 1: nginx is to be asked about those.
unmask_accepted_keep() {
    [ -f "$UNMASK_GATEWAY_CONF" ] && [ ! -f "$UNMASK_ASIDE" ] || return 0
    new=$UNMASK_ACCEPTED.new
    if ! unmask_accepted_copy; then
        rm -rf "$new"
        echo "unmask-gateway: $UNMASK_ACCEPTED could not be written: a start with a configuration that nginx refuses has nothing newer to go back to" >&2
        return 0
    fi
    [ "$(unmask_rendered_sig)" = "$1" ] || { rm -rf "$new"; return 1; }
    rm -rf "$UNMASK_ACCEPTED" && mv "$new" "$UNMASK_ACCEPTED"
}

unmask_accepted_copy() {
    rm -rf "$new"
    mkdir -m 0700 "$new" || return 1
    names=$(for f in $UNMASK_RENDERED; do printf '%s|' "${f##*/}"; done | sed 's/\./\\./g')
    for f in $UNMASK_RENDERED /etc/nginx/unmask-gateway-location.inc /etc/nginx/unmask-gateway-proxies.inc "$UNMASK_GATEWAY_CONF"; do
        [ -f "$f" ] || continue
        (
            umask 077 # http.inc holds the key the pass cookies are signed with
            sed -E "s#^([[:space:]]*include[[:space:]]+)(/etc/unmask|/etc/nginx)/(${names}unmask-gateway-(location|proxies)\\.inc);#\\1$UNMASK_ACCEPTED/\\3;#" "$f" > "$new/${f##*/}"
        ) || return 1
    done
    chown -R --reference=/etc/unmask "$new" 2>/dev/null || true
}
