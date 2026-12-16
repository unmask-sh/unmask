#!/bin/sh
# postinstall for unmask-plugin-nginx (fat).  Thin wrapper around the on-disk
# module placer:
#   1. Run /usr/share/unmask/plugin/place-module.sh -- picks the bundled .so
#      matching the host nginx (or fail-safe-disables the module if none
#      matches).  The SAME script runs before every start of nginx.service
#      (unmask-place-module.service), so a host nginx UPGRADE re-picks the module too --
#      this is what closes the host-nginx-upgrade .so orphan (= a routine
#      `yum/apt upgrade` of nginx no longer leaves an ABI-incompatible .so that
#      kills nginx on next start).
#   2. daemon-reload so the shipped nginx.service.d drop-in takes effect.

PLACER=/usr/share/unmask/plugin/place-module.sh
if [ -r "$PLACER" ]; then
    if sh "$PLACER"; then
        # Placing the module unlinks the .so a running nginx still has mapped, so a
        # reload is not enough here: `nginx -s reload` re-reads the config but does
        # not re-exec the master, leaving it on the old (now deleted) module image.
        # Say so at the moment the new module lands -- unmask-web-nginx draws the
        # same distinction for its own step.
        echo "unmask-plugin-nginx: module placed -- nginx NOT touched."
        echo "  → a NEW plugin .so needs a RESTART to load (a reload keeps the old one):"
        echo "    sudo systemctl restart nginx   (or: sudo service nginx restart)"
    else
        # The placer exits 1 when it leaves nginx without a module -- none
        # bundled for this nginx version, a modules path it cannot write, musl
        # without gcompat -- and says why, and what to do, right above.  The
        # package stays installed: the bundle, the placer and the drop-in are
        # what gets the module in once the cause is gone, so this is not the
        # package's failure (a failed postinstall would leave dpkg with a
        # half-configured package and rpm with a scriptlet error for a host
        # that is, in fact, correctly set up to wait).
        echo "unmask-plugin-nginx: NO module placed -- nginx runs WITHOUT unmask until one is (see above)." >&2
    fi
else
    echo "unmask-plugin-nginx: $PLACER missing -- module not placed." >&2
fi

# Pick up the drop-in (= /usr/lib/systemd/system/nginx.service.d/
# 10-unmask-repick.conf, shipped by this package with the unit it names,
# unmask-place-module.service) so the next nginx (re)start
# re-runs the placer and a host nginx UPGRADE is re-picked automatically.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2>/dev/null || true
    # An nginx built from source: the placer wrote a watch on its binary
    # (unmask-nginx-binary.path) and one for a build under its prefix
    # (unmask-nginx-build.path), and switched them on.  Again here, after
    # the reload above has read this version's services for them: an upgrade
    # may have changed those files.
    WATCH=/etc/systemd/system/unmask-nginx-binary.path
    if [ -f "$WATCH" ]; then
        systemctl enable unmask-nginx-binary.path >/dev/null 2>&1 || true
        if systemctl restart unmask-nginx-binary.path 2>/dev/null; then
            echo "unmask-plugin-nginx: watching $(sed -n 's/^PathChanged=//p' "$WATCH") -- when that nginx is built again, unmask"
            echo "  steps out of its way until the module is placed for the new build (unmask-nginx-binary.path)."
        fi
    fi
    if [ -f /etc/systemd/system/unmask-nginx-build.path ]; then
        systemctl enable unmask-nginx-build.path >/dev/null 2>&1 || true
        systemctl restart unmask-nginx-build.path 2>/dev/null || true
    fi
else
    # Non-systemd hosts have no nginx unit to order a re-pick before
    # (Alpine ships no nginx OpenRC service at all; SysV nginx scripts are
    # package-owned), and nfpm cannot emit an apk trigger that fires on a nginx
    # upgrade.  The install-time pick above is done, but a LATER host nginx
    # upgrade is NOT re-picked automatically -- an ABI-mismatched .so would then
    # fail `nginx -t`.  Point the operator at the manual / pre-start re-pick.
    echo "unmask-plugin-nginx: no systemd here -- the module was placed for the current"
    echo "  nginx, but a future host nginx UPGRADE needs a re-pick."
    echo "  After upgrading nginx, run:  sh $PLACER"
    echo "  (or call it from your nginx service's pre-start hook -- e.g. an OpenRC"
    echo "   start_pre -- so every nginx start re-picks the matching module)."
fi

exit 0
