#!/bin/sh
# unmask-web-apache postinstall.
# RHEL: /etc/httpd/conf.d/unmask-web.conf, Debian: /etc/apache2/conf-available/unmask-web.conf
#
#  1. apachectl configtest validates syntax (= fails if required modules are missing)
#  2. If SELinux is enforcing, auto-enables httpd_can_network_connect to match
#     unmask-web-nginx (opt out with UNMASK_SKIP_SETSEBOOL=1)
#  3. On pass, runs apachectl graceful (= reload).  Failures are not treated as errors.


# RHEL pattern.
RHEL_CONF=/etc/httpd/conf.d/unmask-web.conf
DEBIAN_CONF=/etc/apache2/conf-available/unmask-web.conf
DEBIAN_LINK=/etc/apache2/conf-enabled/unmask-web.conf

if [ -f "$RHEL_CONF" ]; then
    echo "unmask-web-apache: installed snippet at $RHEL_CONF"
elif [ -f "$DEBIAN_CONF" ]; then
    echo "unmask-web-apache: installed snippet at $DEBIAN_CONF"
    # The snippet uses ProxyPass/ProxyPassReverse (= mod_proxy + mod_proxy_http),
    # RequestHeader (= mod_headers) and the opt-in LuaHookAccessChecker
    # (= mod_lua).  Debian's apache2 enables NONE of these by default, so a bare
    # `a2enconf unmask-web` would arm a config that fails the next
    # `systemctl restart apache2`.  Enable the modules first (= deb-only path;
    # RHEL httpd loads mod_proxy itself, and a2enmod does not exist there anyway).
    if command -v a2enmod >/dev/null 2>&1; then
        a2enmod proxy proxy_http headers lua >/dev/null 2>&1 || true
    fi
    # Resolve a configtest command (= Debian ships apache2ctl; apachectl is an alias).
    CONFIGTEST=""
    if command -v apache2ctl >/dev/null 2>&1; then
        CONFIGTEST=apache2ctl
    elif command -v apachectl >/dev/null 2>&1; then
        CONFIGTEST=apachectl
    fi
    if [ ! -e "$DEBIAN_LINK" ] && command -v a2enconf >/dev/null 2>&1; then
        # Gate on a passing configtest so we never enable the conf when Apache's
        # base config (now with the modules loaded) is already broken.  After
        # a2enconf, re-validate and roll back with a2disconf if the conf broke
        # anything — that guarantees the next restart cannot fail because of us.
        if [ -z "$CONFIGTEST" ] || "$CONFIGTEST" configtest >/dev/null 2>&1; then
            a2enconf unmask-web >/dev/null 2>&1 || true
            if [ -n "$CONFIGTEST" ] && ! "$CONFIGTEST" configtest >/dev/null 2>&1; then
                a2disconf unmask-web >/dev/null 2>&1 || true
                echo "unmask-web-apache: WARNING — config invalid after a2enconf; reverted (a2disconf)."
                echo "  → ensure mod_proxy/mod_proxy_http/mod_lua are installed, then: sudo a2enconf unmask-web"
            else
                echo "unmask-web-apache: enabled via a2enconf"
            fi
        else
            echo "unmask-web-apache: WARNING — 'apache2ctl configtest' failed; not enabling unmask-web."
            echo "  → fix the existing Apache config, then: sudo a2enconf unmask-web"
        fi
    fi
fi

# SELinux: httpd (httpd_t) needs the httpd_can_network_connect bool to proxy /
# auth_request to the admin at 127.0.0.1:9477.  Without it apache-unmask.lua's
# connect is DENIED and it returns DECLINED -- the challenge silently never
# fires (a security control failing open).  Auto-enable to match unmask-web-nginx
# so install-and-go works; opt out with UNMASK_SKIP_SETSEBOOL=1.  Persistent (-P).
if [ -z "${UNMASK_SKIP_SETSEBOOL:-}" ] &&
   command -v getenforce >/dev/null 2>&1 &&
   [ "$(getenforce 2>/dev/null)" = "Enforcing" ] &&
   command -v setsebool >/dev/null 2>&1 &&
   command -v getsebool >/dev/null 2>&1; then
    if getsebool httpd_can_network_connect 2>/dev/null | grep -q ' --> off'; then
        if setsebool -P httpd_can_network_connect 1 2>/dev/null; then
            echo "unmask-web-apache: SELinux setsebool -P httpd_can_network_connect 1 applied"
            echo "  (= httpd can now connect to unmask.  set UNMASK_SKIP_SETSEBOOL=1 to opt out)"
        else
            echo "unmask-web-apache: WARNING -- setsebool failed."
            echo "  -> run manually: sudo setsebool -P httpd_can_network_connect 1"
        fi
    fi
fi

if command -v apachectl >/dev/null 2>&1; then
    if apachectl configtest >/dev/null 2>&1; then
        apachectl graceful >/dev/null 2>&1 || true
        echo "unmask-web-apache: httpd graceful reload requested."
    else
        echo "unmask-web-apache: WARNING — 'apachectl configtest' did NOT pass."
        echo "  → likely missing modules. Try:"
        echo "    sudo yum install mod_lua    (RHEL)"
        echo "    sudo a2enmod proxy proxy_http lua headers   (Debian)"
    fi
elif command -v httpd >/dev/null 2>&1; then
    echo "unmask-web-apache: please run 'sudo systemctl reload httpd'"
elif command -v apache2ctl >/dev/null 2>&1; then
    echo "unmask-web-apache: please run 'sudo systemctl reload apache2'"
else
    echo "unmask-web-apache: Apache binary not found — install httpd / apache2 first."
fi

# forward-auth was removed in 0.1.62, and this package is forward-auth: the
# daemon now answers its Lua hook with a pass for every request.  It is
# built once more, with the files it had, because the exact version pins
# would otherwise hold back the upgrade of every unmask package on a host
# that has it; a later release removes it.  Said on every install and
# upgrade, before the banner below (which a finished setup skips): the
# operator who has to move is reading this output now.
echo "unmask-web-apache: WARNING -- forward-auth was removed in unmask 0.1.62.  The Lua hook this package"
echo "  ships now lets every request through unchecked: no challenge, no ban, no rate limit."
echo "  This is a transitional package, and a later release removes it."
echo "  -> put the unmask gateway container in front of Apache (https://unmask.sh/install/#gateway),"
echo "     or an nginx with the unmask module, then remove the LuaHookAccessChecker lines and reload"
echo "     Apache.  UPGRADING.md has the steps."

# setup wizard URL + token hint.
#
# Only while the setup is still to be done -- the token is there until the
# wizard has been completed.  As unmask-web-nginx's banner, which this one
# mirrors: shown on every upgrade it pushed what the unmask package prints
# about the upgrade out of sight, and it read the token from the pre-0.1.9
# path, so a new install never saw it.
TOKEN_FILE=/var/lib/unmask/.setup-token
[ -r "$TOKEN_FILE" ] || TOKEN_FILE=/etc/unmask/.setup-token
if [ ! -r "$TOKEN_FILE" ]; then
    exit 0
fi
host=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo localhost)
echo ""
echo "================================================================"
echo "  unmask web (Apache) — initial setup"
echo "  ================================================================"
echo "  open in your browser:"
echo "    https://${host}/unmask/admin/setup/"
token=$(cat "$TOKEN_FILE" 2>/dev/null || true)
if [ -n "$token" ]; then
    echo ""
    echo "  setup token:"
    echo "    $token"
    echo ""
    echo "  later:  sudo cat $TOKEN_FILE   (= reprint)"
fi
echo "================================================================"
echo ""

exit 0
