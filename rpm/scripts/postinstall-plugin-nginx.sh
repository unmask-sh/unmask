#!/bin/sh
# postinstall for unmask-plugin-nginx.
#
# Copy from the staging path (/usr/share/unmask/plugin/ngx_http_unmask_module.so)
# to the location specified by the host nginx's `--modules-path=`.  Extracted
# from nginx -V output.  On failure, instruct the user to place it manually.

STAGING=/usr/share/unmask/plugin/ngx_http_unmask_module.so
SO_NAME=ngx_http_unmask_module.so

if ! command -v nginx >/dev/null 2>&1; then
    echo "WARNING: nginx command not found.  module staged at ${STAGING}." >&2
    echo "         Install nginx, then manually copy to the modules-path in your config." >&2
    exit 0
fi

# Extract --modules-path=<path> from nginx -V's configure arguments.
# Example:  --modules-path=/usr/lib64/nginx/modules
MODULES_PATH=$(nginx -V 2>&1 | tr ' ' '\n' | sed -n 's|^--modules-path=||p' | head -1)

if [ -z "$MODULES_PATH" ]; then
    # Old nginx (= below 1.9.11) lacks --modules-path = dynamic modules unsupported.
    # preinstall already validated the nginx version, so this branch is unexpected; defensive.
    echo "ERROR: --modules-path not found in nginx -V (= nginx without dynamic-module support)." >&2
    echo "       module staged at ${STAGING}.  Place manually or install a newer nginx." >&2
    exit 0
fi

echo "unmask-plugin-nginx: nginx's modules-path is ${MODULES_PATH}"

if [ ! -d "$MODULES_PATH" ]; then
    mkdir -p "$MODULES_PATH"
    echo "  created: $MODULES_PATH"
fi

DEST="$MODULES_PATH/$SO_NAME"
# Atomic install: write to a sibling tmp + rename(2) so a running nginx
# worker that still mmaps the old .so doesn't hit ETXTBSY mid-upgrade, and
# a SIGKILL during the copy can't leave a half-written .so on disk.
tmp_so="$DEST.tmp.$$"
cp -f "$STAGING" "$tmp_so"
chmod 0644 "$tmp_so"
mv -f "$tmp_so" "$DEST"

# On SELinux hosts, apply the right context so nginx can load the module.
if command -v restorecon >/dev/null 2>&1; then
    restorecon -F "$DEST" 2>/dev/null || true
fi

echo "  installed: $DEST"

# ---------------------------------------------------------------------------
# Auto-install load_module — drop a load .conf into the dir the distro's
# nginx package includes at main scope.  Distro conventions:
#   - nginx official RPM (= rhel/centos):  /usr/share/nginx/modules/*.conf
#   - Debian/Ubuntu nginx package:         /etc/nginx/modules-enabled/*.conf
# Grep nginx.conf to find the include target (= fall back to writing into
# nginx.conf directly if needed).  The dropped .conf is treated as config —
# upgrade will not overwrite it.
# ---------------------------------------------------------------------------
NGINX_CONF=/etc/nginx/nginx.conf
LOAD_LINE="load_module \"$DEST\";"
# A line that loads the module: not one behind a # (see place-module.sh).
LOAD_LIVE='^[^#]*load_module[[:space:]][^#]*ngx_http_unmask_module'
LOAD_DROPPED=""
# The conf this run wrote, for the note the removal reads (below).
DROP_PLACED=""

if [ -r "$NGINX_CONF" ]; then
    # The directory of the first absolute-path include ahead of every block:
    # nginx takes a load_module no later than that.  place-module.sh's
    # main_include_dir, which says more; spelled for busybox awk (Alpine) too.
    INCLUDE_DIR=$(awk '
        {
            line = $0
            sub(/#.*/, "", line)
            block = sub(/[{].*/, "", line)
            if (line ~ /^[[:space:]]*include[[:space:]]/) {
                n = split(line, w, " ")
                for (i = 1; i <= n; i++) {
                    if (substr(w[i], 1, 1) == "/") { print w[i]; exit }
                }
            }
            if (block) { exit }
        }
    ' "$NGINX_CONF" | sed 's|/\*\.conf;$||; s|;$||' | head -1)
    if [ -n "$INCLUDE_DIR" ] && [ -d "$INCLUDE_DIR" ]; then
        DROP="$INCLUDE_DIR/50-mod-unmask.conf"
        # Skip when the operator already loads the module elsewhere (a hand
        # line in nginx.conf or their own conf in this dir) -- dropping ours
        # next to theirs makes nginx -t fail with "module is already loaded".
        # Matches place-module.sh (the fat variant's placer).
        FOREIGN=""
        if grep -q "$LOAD_LIVE" "$NGINX_CONF" 2>/dev/null; then
            FOREIGN="$NGINX_CONF"
        else
            for f in "$INCLUDE_DIR"/*.conf; do
                [ -f "$f" ] || continue
                [ "$f" = "$DROP" ] && continue
                if grep -q "$LOAD_LIVE" "$f" 2>/dev/null; then
                    FOREIGN="$f"
                    break
                fi
            done
        fi
        if [ -n "$FOREIGN" ]; then
            rm -f "$DROP" 2>/dev/null
            echo "  load_module already present in $FOREIGN (= operator-managed; idempotent skip)"
        else
            echo "$LOAD_LINE" > "$DROP"
            chmod 0644 "$DROP"
            echo "  load_module conf: $DROP"
            DROP_PLACED=$DROP
        fi
        LOAD_DROPPED=1
    fi
fi

if [ -z "$LOAD_DROPPED" ]; then
    # Could not auto-drop → instruct the user to add manually.
    echo ""
    echo "  WARNING: could not auto-place load_module (= no main-scope include dir found;"
    echo "           non-standard for this distro's nginx package).  Add manually:"
    echo "             At the top of $NGINX_CONF (= outside http {})"
    echo "               $LOAD_LINE"
fi

# Note where the module and the conf that loads it went: the removal
# (preremove-plugin-nginx.sh) looks there first, whatever nginx.conf says by
# then.  The same note, in the same place, as place-module.sh keeps for the
# bundle variant.  The directory is in the unmask user's tree, so the note is
# made under a fresh name and renamed into place -- a link planted at either
# name is replaced, never written through.
WIRED_STATE=/var/lib/unmask/plugin/.wired
if mkdir -p "${WIRED_STATE%/*}" 2>/dev/null; then
    wired_tmp="$WIRED_STATE.tmp.$$"
    rm -f "$wired_tmp" 2>/dev/null
    if ( set -C
         { echo "so $DEST"
           if [ -n "$DROP_PLACED" ]; then echo "conf $DROP_PLACED"; fi
         } > "$wired_tmp" ) 2>/dev/null; then
        mv -f "$wired_tmp" "$WIRED_STATE" 2>/dev/null || rm -f "$wired_tmp" 2>/dev/null
    fi
fi

# NOTE: this thin plugin variant deliberately does NOT drop an include for the
# rendered JA4 maps.  The unmask-web-nginx package already symlinks the real
# rendered file (= /var/lib/unmask/nginx/http.inc) into http {} scope as
# /etc/nginx/conf.d/00-unmask.conf, so a second include here is redundant -- and
# the old /etc/unmask/nginx-rendered.conf path this block used was retired
# (= render-nginx now writes http.inc), so the include pointed at a file that is
# never produced and made `nginx -t` fail on every install.  Matches
# postinstall-plugin-nginx-fat.sh, which has no such block.

# The module reads the ban list (/var/lib/unmask/nginx/banned.txt, or
# nginx.honeypot.ban_file_path) from the WORKER, which runs as nginx.conf's
# `user`.  When that user cannot read it, nginx enforces no ban -- and says so
# only in error.log, once a minute per worker.  Say it here too.
BAN_LIST=/var/lib/unmask/nginx/banned.txt
if [ -e "$BAN_LIST" ]; then
    wu=$(sed -n 's/^[[:space:]]*user[[:space:]]\{1,\}\([^[:space:];]\{1,\}\).*/\1/p' "$NGINX_CONF" 2>/dev/null | head -1)
    [ -n "$wu" ] || wu=$(nginx -V 2>&1 | sed -n 's/.*--user=\([^[:space:]]*\).*/\1/p' | head -1)
    [ -n "$wu" ] || wu=nobody
    if ! su -s /bin/sh "$wu" -c "test -r '$BAN_LIST'" 2>/dev/null; then
        echo ""
        echo "  WARNING: nginx's worker user '$wu' cannot read $BAN_LIST, so nginx enforces no ban."
        echo "           Let it pass through every directory on the path (x) and read the file (r);"
        echo "           \`unmask doctor\` names the one in the way (the unmask package from 0.1.53-rc13 sets this)."
    fi
fi

echo ""
echo "next steps:"
echo "  sudo dnf install unmask-web-nginx       (= installs the /unmask/* proxy + upstream)"
echo "  sudo nginx -t && sudo systemctl reload nginx"

exit 0
