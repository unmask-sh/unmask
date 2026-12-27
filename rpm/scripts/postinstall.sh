#!/bin/sh
# Runs after the first install / upgrade.
#   - Fix permissions on /etc/unmask/ (= so the unmask user can write from the web)
#   - Generate /etc/unmask/config.yml via `unmask config-init`
#   - Generate the nginx snippets in /var/lib/unmask/nginx/ (= render-nginx)
#   - Work out whether the new daemon will leave a schema update for the
#     operator (read-only; the daemon applies the schema when it starts)
#   - systemd reload + enable, and (re)start the daemon once
#
# Note: do NOT `set -eu` here.  This postinstall has no abort requirement
# (= even when one step fails we want to reach "next init system detection
# + symlink installation").  In particular, apk-tools v3 hooks run inside
# memfd + sanitized env + chroot, and any unexpected failure in an earlier
# step like `unmask config-init` can `set -e` abort the whole
# script and prevent the OpenRC symlink from being created (= reported on
# 2026-05-10 22:14 JST [B]).  Silence failures per-step with
# `|| true` or `|| echo "WARNING"`.

CONFIG_DIR=/etc/unmask
CONFIG=$CONFIG_DIR/config.yml

# >>> nginx-layout >>>
# Whose nginx this is, and where unmask's part of its configuration lives.
#
# A distribution's nginx reads /etc/nginx/nginx.conf, and that file includes
# directories a package may put a file into: the packages wire unmask in
# there.  An nginx built from source -- by hand under /usr/local/nginx, by a
# hosting panel under a prefix of its own -- keeps its nginx.conf elsewhere,
# says nothing about directories, and the file is its builder's (a panel
# writes it again when it pleases).  The packages edit nothing of such an
# nginx.  They keep directories of their own, root's, and the operator
# includes two of them, once:
#
#     include /usr/share/unmask/nginx/modules-enabled/*.conf;    the first line of nginx.conf
#     include /usr/share/unmask/nginx/conf.d/*.conf;             the first line inside http { }
#
# (The first line inside http { }: ahead of every server block and of every
# include that brings the sites in.  A server that includes unmask's
# server.inc names a log format the http directory defines, and nginx wants
# the definition first.)
#
# Wildcard includes, which nginx accepts with nothing behind them: the module
# can be taken out again (the fail-safe) and the packages removed with the two
# lines still there, and nginx starts.  The module file is kept beside them
# ($OWN_SO_DIR), not under the prefix of that nginx.
#
# The lines between the two markers are the same, byte for byte, in every
# script that carries them; nginx-layout_test.sh fails when they differ.
OWN_NGINX_DIR=/usr/share/unmask/nginx
OWN_MAIN_DIR=$OWN_NGINX_DIR/modules-enabled
OWN_HTTP_DIR=$OWN_NGINX_DIR/conf.d
OWN_SO_DIR=$OWN_NGINX_DIR/modules
PACKAGED_NGINX_CONF=/etc/nginx/nginx.conf

# The nginx these scripts ask is the one a root shell finds.  One built by
# hand is commonly linked into /usr/local/sbin, which a shell and systemd
# search and the PATH apt and rpm give a package's scripts does not: it is
# looked for there too, when the PATH given has none.
command -v nginx >/dev/null 2>&1 || PATH=$PATH:/usr/local/sbin:/usr/local/bin

# What a test overrides: `nginx -V`, and the configuration as nginx reads it
# (every included file; nothing when the configuration does not load).
_nl_nginx_v() { nginx -V 2>&1; }
_nl_nginx_dump() { nginx_test -T 2>/dev/null; }

# nginx_built: where the nginx on PATH looks for its files, as it was built:
# _nl_conf, the main configuration file (--conf-path, or conf/nginx.conf), and
# _nl_pid, the pid file (--pid-path, or logs/nginx.pid), each under _nl_prefix
# (--prefix, or nginx's own default) unless it is absolute.  The distributions'
# nginx.conf, and no pid file, when there is no nginx to ask, or none that
# answers like one.  Asks once, and reads the answer without another process:
# the placer runs before every start of nginx.
nginx_built() {
    _nl_prefix=/usr/local/nginx _nl_conf=conf/nginx.conf _nl_pid=logs/nginx.pid
    _nl_v=""
    if command -v nginx >/dev/null 2>&1; then _nl_v=$(_nl_nginx_v); fi
    case "$_nl_v" in
        *"configure arguments:"*) ;;
        *) _nl_conf=$PACKAGED_NGINX_CONF _nl_pid=""; return 0 ;;
    esac
    for _nl_arg in $_nl_v; do
        case "$_nl_arg" in
            --prefix=?*)    _nl_prefix=${_nl_arg#*=} ;;
            --conf-path=?*) _nl_conf=${_nl_arg#*=} ;;
            --pid-path=?*)  _nl_pid=${_nl_arg#*=} ;;
        esac
    done
    case "$_nl_conf" in /*) ;; *) _nl_conf=$_nl_prefix/$_nl_conf ;; esac
    case "$_nl_pid" in /*) ;; *) _nl_pid=$_nl_prefix/$_nl_pid ;; esac
}

# nginx_conf_path: that nginx's main configuration file.
nginx_conf_path() { nginx_built; echo "$_nl_conf"; }

# nginx_is_packaged: 0 when that file is the one the distributions use.
nginx_is_packaged() { [ "$(nginx_conf_path)" = "$PACKAGED_NGINX_CONF" ]; }

# nginx_pid_path: the file that nginx keeps its process id in: the one its main
# configuration file names, or the one it was built with.
nginx_pid_path() {
    nginx_built
    _nl_named=$(sed -n -e 's/#.*//' \
        -e "s/^\(.*[;{}]\)\{0,1\}[[:space:]]*pid[[:space:]][[:space:]]*[\"']\{0,1\}\([^\"';[:space:]]*\).*/\2/p" \
        "$_nl_conf" 2>/dev/null | head -1)
    case "$_nl_named" in
        "") echo "$_nl_pid" ;;
        /*) echo "$_nl_named" ;;
        *)  echo "$_nl_prefix/$_nl_named" ;;
    esac
}

# nginx_test <-t|-T>: run nginx with that, and leave no pid file where there
# was none.  nginx opens its pid file for a test as well, and where there is
# none -- it is stopped, or has never run -- it makes one, empty.  On a host
# with SELinux that file has the type of what a package's script makes in
# /run.  The nginx service may not open it, and the next start of nginx fails
# on its own pid file (13: Permission denied) until somebody removes it.
#
# A directory in /run that the pid file is kept in -- Alpine's /run/nginx --
# is made by the service as it starts: before the first start there is none,
# and the test fails on a configuration with nothing wrong.  It is made for
# the test, and goes with the pid file.  _NL_RUN_DIR is what a test points
# elsewhere.
_NL_RUN_DIR=/run
nginx_test() {
    _nl_made=$(nginx_pid_path) _nl_dir=""
    if [ -e "$_nl_made" ] || [ -L "$_nl_made" ]; then _nl_made=""; fi
    case "$_nl_made" in
        "$_NL_RUN_DIR"/*/*|/var/run/*/*) [ -d "${_nl_made%/*}" ] || _nl_dir=${_nl_made%/*} ;;
    esac
    [ -z "$_nl_dir" ] || mkdir "$_nl_dir" 2>/dev/null || _nl_dir=""
    nginx "$@"
    _nl_rc=$?
    # One with something in it is that of an nginx started meanwhile.
    if [ -n "$_nl_made" ] && [ -f "$_nl_made" ] && [ ! -L "$_nl_made" ] && [ ! -s "$_nl_made" ]; then
        rm -f "$_nl_made" 2>/dev/null
    fi
    [ -z "$_nl_dir" ] || rmdir "$_nl_dir" 2>/dev/null
    return "$_nl_rc"
}

# nginx_missing: what this nginx was built without, of what unmask's
# configuration needs from it besides the module -- "realip", or nothing.
# The files nginx includes read $realip_remote_addr, a variable nginx has
# only when it was configured --with-http_realip_module.  Every
# distribution's build is; a plain ./configure is not, and that nginx stops
# on those files (unknown "realip_remote_addr" variable -- no file named, so
# nothing points at unmask).  Such an nginx gets nothing of unmask to read.
# Nothing is missing where nginx cannot be asked how it was built.
nginx_missing() {
    _nl_mv=$(_nl_nginx_v)
    case "$_nl_mv" in
        *"configure arguments:"*) ;;
        *) return 0 ;;
    esac
    case "$_nl_mv" in
        *--with-http_realip_module*) ;;
        *) echo realip ;;
    esac
}

# own_includes_missing: which of the two include lines the configuration of
# a self-built nginx does not carry -- "main", "http", both (one per line) or
# nothing.  Read from the configuration as nginx reads it, so that a line in
# an included file counts; from the main file alone when that cannot be had.
own_includes_missing() {
    _nl_cfg=$(_nl_nginx_dump)
    [ -n "$_nl_cfg" ] || _nl_cfg=$(cat "$(nginx_conf_path)" 2>/dev/null)
    for _nl_k in main http; do
        case $_nl_k in
            main) _nl_d=$OWN_MAIN_DIR ;;
            *)    _nl_d=$OWN_HTTP_DIR ;;
        esac
        # grep reads to the end (no -q).  One that stops at the first match
        # leaves sed and printf writing into a closed pipe, and where SIGPIPE
        # is ignored -- a systemd service, which is where this runs before
        # every nginx start -- each of them says so in the journal.
        printf '%s\n' "$_nl_cfg" | sed 's/#.*//' |
            grep -E "(^|[[:space:];{}])include[[:space:]]+[\"']?$_nl_d/[*][.]conf[\"']?[[:space:]]*;" >/dev/null ||
            echo "$_nl_k"
    done
}

# own_includes_say <package>: name the include lines still to be added and the
# file they go into.  Says nothing once both are there.
own_includes_say() {
    _nl_miss=" $(own_includes_missing | tr '\n' ' ')"
    [ "$_nl_miss" = " " ] && return 0
    echo ""
    echo "$1: this nginx was not installed from a package, so nothing of its"
    echo "  configuration is edited.  Add to $(nginx_conf_path), once:"
    case "$_nl_miss" in *" main "*)
        echo ""
        echo "      include $OWN_MAIN_DIR/*.conf;     <- as the first line of the file"
        ;;
    esac
    case "$_nl_miss" in *" http "*)
        echo ""
        echo "      include $OWN_HTTP_DIR/*.conf;     <- as the first line inside http { }"
        ;;
    esac
    echo ""
    echo "  then  nginx -t  and reload nginx.  (One that runs with an unmask module already has to be"
    echo "  restarted for a new one: a reload keeps the module it has.)"
    echo "  Both lines can stay when unmask is removed: nginx reads them as nothing then."
}
# service_restart_cmd <service>: the command that restarts <service> on this
# host, for a line that asks the operator for a restart -- systemctl where
# systemd runs the host, rc-service where there is OpenRC (Alpine), service
# where there is that (SysVinit: CentOS 6) -- or nothing where there is no
# telling (a container with no init system).  Those lines named systemctl
# on every host.  _NL_SYSTEMD_DIR is what a test points elsewhere.
_NL_SYSTEMD_DIR=/run/systemd/system
service_restart_cmd() {
    if [ -d "$_NL_SYSTEMD_DIR" ] && command -v systemctl >/dev/null 2>&1; then
        echo "systemctl restart $1"
    elif command -v rc-service >/dev/null 2>&1; then
        echo "rc-service $1 restart"
    elif command -v service >/dev/null 2>&1; then
        echo "service $1 restart"
    fi
}
# <<< nginx-layout <<<

# nginx_worker_group <nginx.conf>: the group nginx's workers run in -- the
# second word of that file's `user`, or the first one's primary group; where
# the file names no user, what the binary was configured with (--group=, or
# the group of --user=).  Nothing when neither says, or for a group this host
# does not have.
#
# The daemon shares its sockets with that group, and has to be a member to
# hand them over (the drop-in below).  The first group of a fixed list that
# exists is not always it: every Debian has a www-data group, nginx or not,
# and a hosting panel's nginx runs as a user of the panel's own.
nginx_worker_group() {
    _wg=$(sed -n 's/^[[:space:]]*user[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$1" 2>/dev/null | head -1)
    # shellcheck disable=SC2086
    set -- $_wg
    _wg_u=${1:-}
    _wg_g=${2:-}
    if [ -z "$_wg_u" ] && command -v nginx >/dev/null 2>&1; then
        _wg_v=$(_nl_nginx_v | tr ' ' '\n')
        _wg_u=$(printf '%s\n' "$_wg_v" | sed -n 's|^--user=||p' | head -1)
        _wg_g=$(printf '%s\n' "$_wg_v" | sed -n 's|^--group=||p' | head -1)
    fi
    if [ -z "$_wg_g" ] && [ -n "$_wg_u" ]; then
        _wg_g=$(id -gn "$_wg_u" 2>/dev/null)
    fi
    [ -n "$_wg_g" ] && getent group "$_wg_g" >/dev/null 2>&1 && echo "$_wg_g"
}

# Permissions: 0755 unmask:unmask.  config.yml is 0640 to protect secrets.
# nginx runs as a different user but traverses /etc/unmask/ to read the
# rendered conf.
#
# -h: do NOT follow symlinks.  GNU chown's default is to follow file symlinks
# and change the target's ownership, so a compromised unmask user could plant
# /etc/unmask/foo -> /etc/shadow before a re-install and re-run the post-install
# to flip the target's owner.  -h leaves symlink targets alone.
chown -h -R unmask:unmask "$CONFIG_DIR" 2>/dev/null || true
chmod 0755 "$CONFIG_DIR" 2>/dev/null || true

CONFIG_MADE=""
# The directory is the unmask user's (above), so config.yml there may be a
# symbolic link that user made: root does not follow one.  chown and chmod
# act on a link's target, so a link to a file of root's had this script hand
# that file to unmask.  (config-init refuses a link by itself.)
if [ -L "$CONFIG" ]; then
    echo "unmask: WARNING: $CONFIG is a symbolic link; it and its target are left as they are (the daemon reads it as the unmask user)"
else
    if [ ! -f "$CONFIG" ]; then
        /usr/sbin/unmask config-init -out "$CONFIG" || \
            echo "unmask: WARNING: config-init failed (= run sudo /usr/sbin/unmask config-init -out $CONFIG manually later)"
        [ -f "$CONFIG" ] && CONFIG_MADE=1 && echo "unmask: generated $CONFIG with random secrets"
    fi
    chown -h unmask:unmask "$CONFIG" 2>/dev/null || true
    chmod 0640 "$CONFIG" 2>/dev/null || true
fi

# Setup token (= protects against a third party racing through the wizard
# first).  Skip if a user already exists in the user table (= idempotent
# across upgrades).  The token is transient state, so it lives under
# /var/lib/unmask (FHS), not next to config.yml; the daemon also reads the
# pre-0.1.9 /etc/unmask/.setup-token as a fallback for upgrades mid-setup.
TOKEN_FILE=/var/lib/unmask/.setup-token
# Generate the token only on a fresh install (= $1 == "1" for rpm /
# "configure" for deb).  apk passes the package version string as $1 (never
# "1" / "configure"), so Alpine is detected via /lib/apk -- otherwise the
# setup token is never created on Alpine and the setup wizard's anti-hijack
# token check is bypassable (= the first visitor could create the admin
# account).
# deb's "configure" fires on UPGRADES too, not just fresh installs; gate it on
# an empty $2 (the previous version, set only on upgrade) so `apt upgrade`
# doesn't re-mint the token and re-lock the admin UI behind the wizard.  (The
# daemon also clears a stale token at runtime once an admin user exists.)
# apk is gated the same way: it runs this script after an upgrade with
# `<new version> <old version>`, and after an install with the new version
# alone (apk-tools 2.14 and 3.0).  It was not gated: every run on Alpine was
# taken for an install, and the inner `[ ! -f "$TOKEN_FILE" ]` kept only an
# install still being set up from a second token.  An upgrade of one that had
# been set up -- the setup deletes the token -- minted a new one, printed the
# wizard's banner and the steps below, and unmask-web-nginx its own banner
# after them.
#
# What tells apk is the version string.  /lib/apk alone is also there where
# apk-tools is installed on another distribution.
APK=""
case "${1:-}" in
    [0-9]*.*) [ ! -d /lib/apk ] || APK=1 ;;
esac
if [ "${1:-}" = "1" ] || { [ "${1:-}" = "configure" ] && [ -z "${2:-}" ]; } || { [ -n "$APK" ] && [ -z "${2:-}" ]; }; then
    if [ ! -f "$TOKEN_FILE" ]; then
        token=$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')
        # Written to a new file beside it (mktemp: 0600 from the start, so
        # no reader races a chmod) and renamed over the name: the directory
        # is the unmask user's, and a symbolic link left at the name had
        # root write the token into its target.
        if tf=$(mktemp "$(dirname "$TOKEN_FILE")/.setup-token.XXXXXX"); then
            if printf '%s\n' "$token" > "$tf" && chown -h unmask:unmask "$tf" && mv -f "$tf" "$TOKEN_FILE"; then
                :
            else
                rm -f "$tf"
                echo "unmask: WARNING: could not write $TOKEN_FILE"
            fi
        fi
        # The admin listens on localhost:9477.  External access is intended
        # to go through a web server at https://host/unmask/admin/setup/.
        # That's why the user is expected to install `unmask-web-nginx` next.
        # unmask-web-apache, offered here until 0.1.61, was forward-auth for
        # Apache: 0.1.62 removed forward-auth, and 0.1.63 the package.
        host=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo your-host)
        echo ""
        echo "================================================================"
        echo "  unmask install — initial setup wizard"
        echo "  ================================================================"
        # The command of the package manager that is running this script: the
        # line read "sudo dnf install" on Debian, Ubuntu and Alpine too, and
        # on an rpm host that has only yum.
        if [ -n "$APK" ]; then
            pm_install="apk add"
        elif [ "${1:-}" = "configure" ]; then
            pm_install="apt install"
        elif command -v dnf >/dev/null 2>&1; then
            pm_install="dnf install"
        else
            pm_install="yum install"
        fi
        echo "  next step: install web integration to expose the admin UI"
        echo "    sudo $pm_install unmask-web-nginx     (= /etc/nginx/conf.d/ snippet)"
        echo "  -> once done, open https://${host}/unmask/admin/setup/ to launch the wizard."
        echo ""
        echo "  setup token (= enter in the wizard):"
        echo "    $token"
        echo ""
        echo "  later:  sudo cat $TOKEN_FILE   (= reprint)"
        echo "  The token file is deleted automatically when setup completes."
        echo "================================================================"
        echo ""
    fi
fi
# SETUP_PENDING=1: the setup wizard is still to be run -- the token is there
# until it has been, and a new install has just been given one.  Read here,
# before the daemon is restarted below: it clears a token that outlived the
# setup.  The steps for the nginx side, at the end, go by it.
SETUP_PENDING=0
if [ -f "$TOKEN_FILE" ] || [ -f /etc/unmask/.setup-token ]; then
    SETUP_PENDING=1
fi

# Note: schema migration is unified to run as the **DB step of the install
# wizard** on a new install, and as the daemon's own pass when it starts on
# an upgrade.  Don't migrate from this postinstall (= driver / connection
# info are not yet known until the wizard).  The one database access below
# (`migrate -notice`) only reads, and gives up after a few seconds.  CLI
# users running migration manually after rpm install should do:
#   sudo /usr/sbin/unmask migrate -config $CONFIG
# before moving on to the user-create commands.

# Render the nginx snippets (= so `nginx -t` passes on first start).
# render-nginx writes to nginx.output_dir, default /var/lib/unmask/nginx (FHS:
# /etc is the hand-edited config.yml, /var/lib the admin-rendered files).
# Changes via the web auto-render, but the user hasn't opened the web yet right
# after install, so do it once here.
RENDER_DIR=/var/lib/unmask/nginx
/usr/sbin/unmask render-nginx -config "$CONFIG" || \
    echo "unmask: WARNING: render-nginx failed (= $RENDER_DIR/http.inc + server.inc not generated. Please verify manually.)"
# The render runs as root here, so the dir + files land root-owned; the daemon
# runs as unmask and must rewrite them (community-bans map files, web-UI
# re-render), so hand the whole render dir to unmask.
# -h: the files are the unmask user's to replace, a symbolic link included;
# root changes the link, never its target.
chown -h -R unmask:unmask "$RENDER_DIR" 2>/dev/null || true
# http.inc carries unmask_bv_secret -- not world-readable (a local user could
# otherwise read the key and forge _bv cookies).  nginx's master reads config
# as root, so 0640 unmask:unmask is sufficient.
#
# The render writes these modes itself (http.inc 0640, the others 0644); this
# is for files from before it did.  Each file goes to its own mode in one
# step: a `chmod 0644 *.inc` followed by a 0640 for http.inc left the key
# readable by every local user for the moment in between, on every upgrade.
for f in "$RENDER_DIR"/*.inc; do
    # chmod follows a symbolic link: one the unmask user left here would have
    # root change the mode of its target.  The render writes plain files.
    [ -e "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in
        */http.inc) chmod 0640 "$f" 2>/dev/null || true ;;
        *)          chmod 0644 "$f" 2>/dev/null || true ;;
    esac
done

# The ban list ($RENDER_DIR/banned.txt) is read by nginx's WORKER on every
# request, and the worker runs as nginx.conf's `user` (nginx, www-data), not
# as unmask: it has to pass through /var/lib/unmask (x -- no listing) and read
# the file (r).  The directory was 0750 through 0.1.53-rc12, so on every
# install whose worker is another user the module's stat() failed and nginx
# enforced no ban, while the admin showed every ban as in force.  0751 lets
# the worker through; what is inside keeps its own mode -- and the database,
# which a 022 umask may have left 0644, goes to 0640 now that others get
# this far (the daemon does the same on every start).  The ban list itself
# is 0644 (the daemon rewrites it so after every change).
chmod 0751 /var/lib/unmask 2>/dev/null || true
for f in /var/lib/unmask/*.sqlite /var/lib/unmask/*.sqlite-wal /var/lib/unmask/*.sqlite-shm; do
    [ -e "$f" ] && [ ! -L "$f" ] && chmod 0640 "$f" 2>/dev/null || true
done
[ -e "$RENDER_DIR/banned.txt" ] && [ ! -L "$RENDER_DIR/banned.txt" ] && chmod 0644 "$RENDER_DIR/banned.txt" 2>/dev/null || true

# Say so when the worker still cannot read the list (a user with no account
# here, an ACL that shuts it out, a custom path): until it can, nginx
# enforces no ban.  `unmask doctor` reports the same, with the path in the
# way, and the admin shows a notice on every page.
if command -v nginx >/dev/null 2>&1 && [ -e "$RENDER_DIR/banned.txt" ]; then
    wu=$(sed -n 's/^[[:space:]]*user[[:space:]]\{1,\}\([^[:space:];]\{1,\}\).*/\1/p' "$(nginx_conf_path)" 2>/dev/null | head -1)
    [ -n "$wu" ] || wu=$(nginx -V 2>&1 | sed -n 's/.*--user=\([^[:space:]]*\).*/\1/p' | head -1)
    [ -n "$wu" ] || wu=nobody
    if ! su -s /bin/sh "$wu" -c "test -r '$RENDER_DIR/banned.txt'" 2>/dev/null; then
        echo "unmask: WARNING: nginx's worker user '$wu' cannot read $RENDER_DIR/banned.txt, so nginx enforces no ban."
        echo "        Let it pass through every directory on the path (x) and read the file (r); \`unmask doctor\` names the one in the way."
    fi
fi

# A schema update the new daemon will leave for the operator (= an index
# build over a large events table, which it does not run at startup because
# it would be gone for that long; see internal/db/migrator.go).  Worked out
# here, before the restart, so that it does not compete with the starting
# daemon for the database, and printed at the very end, where whoever is
# upgrading is looking.  Empty on a new install and on every upgrade of an
# install whose tables are small: nothing is printed then.
SCHEMA_NOTICE=$(/usr/sbin/unmask migrate -notice -config "$CONFIG" 2>/dev/null || true)

# The daemon is (re)started ONCE below, whatever the init system.
#
# It used to be started twice in a row -- the branch for this kind of install
# (enable --now / try-restart / condrestart), then a "final guarantee" restart
# for the states the first one does not cover.  The daemon applies pending
# migrations when it starts, so on an upgrade with a slow one the first start
# began it, the second killed it part way and began it again.  `restart`
# falling back to `start` covers every state by itself: it replaces a running
# daemon, starts a stopped one, and starts one a prior remove left in an odd
# state (= the admin loop on a reinstall, 2026-07-02, which the final
# guarantee was added for).
#
# init system detection: systemd > OpenRC > SysVinit.
# init.d/unmask is symlinked from /usr/share/unmask/init/unmask.openrc on
# apk hosts.
#
# The group nginx's workers run in.  The daemon shares its sockets with them
# by group (the access-log socket, the admin's unix socket), so it has to be
# in that group; its name differs by distribution (`nginx` on the rpm family
# and Alpine, `www-data` on the deb family, `http` on Arch, old `httpd`).
# The group of the worker user nginx.conf names comes first: it is the one
# that has to get through, where the file says.
NGINX_GROUP=$(nginx_worker_group "$(nginx_conf_path)")
if [ -z "$NGINX_GROUP" ]; then
    for grp in nginx www-data http httpd; do
        getent group "$grp" >/dev/null 2>&1 && NGINX_GROUP="$grp" && break
    done
fi

# join_worker_group: make the unmask user a member of that group.
#
# systemd is told the group in the unit (SupplementaryGroups, the drop-in
# below) and needs no membership.  OpenRC's supervise-daemon and SysVinit's
# runuser give a service the groups its user has in /etc/group, and nothing
# put unmask into nginx's there: the daemon could not hand its access-log
# socket to the workers by group, and fell back to opening it to every local
# user (0666) -- any account on the host could then write access-log lines
# the daemon believed.  The membership takes effect at the daemon's next
# start, which follows below.
join_worker_group() {
    [ -n "$NGINX_GROUP" ] || return 0
    case " $(id -Gn unmask 2>/dev/null) " in *" $NGINX_GROUP "*) return 0 ;; esac
    if command -v usermod >/dev/null 2>&1 && usermod -a -G "$NGINX_GROUP" unmask 2>/dev/null; then
        return 0
    fi
    if command -v gpasswd >/dev/null 2>&1 && gpasswd -a unmask "$NGINX_GROUP" >/dev/null 2>&1; then
        return 0
    fi
    # busybox (Alpine): addgroup <user> <group>.
    if command -v addgroup >/dev/null 2>&1 && addgroup unmask "$NGINX_GROUP" >/dev/null 2>&1; then
        return 0
    fi
    echo "unmask: the unmask user could not be added to the '$NGINX_GROUP' group.  Until it is a member" >&2
    echo "        (and the daemon restarted), nginx's access-log socket is open to every local user." >&2
    return 0
}

# Whether systemd runs this host ("running"), or will ("later"): in an image
# that is being built, or a chroot, it is installed and does not run.  Its
# units are enabled there all the same -- `systemctl enable` makes a link -- or
# what boots from the image has an nginx with the module and no daemon: every
# request passes, and nothing is there to say so.  (Not on Alpine or with
# OpenRC, which have their own branch.)
SYSTEMD_HOST=""
if command -v systemctl >/dev/null 2>&1; then
    if [ -d /run/systemd/system ]; then
        SYSTEMD_HOST=running
    elif [ -z "$APK" ] && ! command -v rc-service >/dev/null 2>&1 && [ ! -x /sbin/openrc-run ]; then
        SYSTEMD_HOST=later
    fi
fi

if [ -n "$SYSTEMD_HOST" ]; then
    # systemd environment (= RHEL 7+ / Ubuntu 16.04+ / Debian 8+ / Arch / etc.)
    #
    # The unit file's `SupplementaryGroups=nginx` works on rpm/Arch but on
    # deb the `nginx` group does not exist, causing setgroups() to fail and
    # leaving the service in **status=216/GROUP** activating loop (= root
    # cause confirmed by [B] on 2026-05-11 00:50).  Reset and re-set
    # SupplementaryGroups= dynamically via a drop-in.
    DROP_IN=/etc/systemd/system/unmask.service.d
    mkdir -p "$DROP_IN"
    {
        echo "[Service]"
        echo "# nginx-family group resolved dynamically (= rpm 'nginx' / deb 'www-data' etc.)."
        echo "# Reset and re-set the unit file's SupplementaryGroups=nginx."
        echo "# (= prevents systemd setgroups() failure (= 216/GROUP) when the group does not exist)"
        echo "SupplementaryGroups="
        if [ -n "$NGINX_GROUP" ]; then
            echo "SupplementaryGroups=$NGINX_GROUP"
        fi
    } > "$DROP_IN/10-group.conf"

    # nginx's access-log socket over a restart of the daemon
    # (admin/internal/nginxlog/handover.go): the daemon hands it to systemd
    # and takes it back on the next start, and the directory it is bound in is
    # kept.  nginx's workers stay connected, and what they log during the
    # restart waits in the socket instead of being refused.  From systemd 236
    # only: its FDSTOREREMOVE lets a socket bound afresh replace the stored
    # one.  Without it a stale socket would stay alive, with nginx's workers
    # connected to it and nobody reading.
    #
    # The same must not happen with a binary from before the handover in this
    # one's place (a downgrade, a copy by hand): it would be handed the kept
    # socket and hold it unread.  So before every start the unit looks for the
    # daemon's marker in the binary about to run and, when it is not there,
    # takes the socket out of the store first (NotifyAccess=exec lets that
    # command speak; `exec` makes it the unit's own control process).
    SYSTEMD_VER=$(systemctl --version 2>/dev/null | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')
    if [ "${SYSTEMD_VER:-0}" -ge 236 ] 2>/dev/null; then
        {
            echo "[Service]"
            echo "# Written by the unmask package (systemd 236 or later): nginx's access-log"
            echo "# socket outlives a restart of the daemon -- systemd keeps it and hands it"
            echo "# back -- so nginx's workers stay connected and lose nothing meanwhile."
            echo "NotifyAccess=exec"
            echo "FileDescriptorStoreMax=1"
            echo "RuntimeDirectoryPreserve=restart"
            echo "Environment=UNMASK_LOG_HANDOVER=1"
            echo "# A binary without the handover is not handed the kept socket."
            echo "ExecStartPre=-/bin/sh -c 'grep -q UNMASK_LOG_HANDOVER /usr/sbin/unmask || exec systemd-notify FDSTOREREMOVE=1 FDNAME=nginxlog'"
        } > "$DROP_IN/20-log-handover.conf"
    else
        rm -f "$DROP_IN/20-log-handover.conf"
    fi

    [ "$SYSTEMD_HOST" = later ] || systemctl daemon-reload || true
    # The mark preremove.sh leaves when a deb removal disabled the unit: the
    # install after it is called like an upgrade (`configure <version>`), and
    # is one more case of a fresh install.
    REMOVED_MARK="$DROP_IN/.disabled-by-remove"
    # apk-tools on a dpkg host: up to 0.1.64-rc2 the prerm took /lib/apk for
    # Alpine and disabled the unit at an upgrade as at a removal, without the
    # mark, and the postinst enabled it again by the same mistake.  The prerm
    # that ran a moment ago is the replaced version's.
    OLD_PRERM=""
    if [ "${1:-}" = "configure" ] && [ -d /lib/apk ] && dpkg --compare-versions "${2:-}" lt 0.1.64-0.3 2>/dev/null; then
        OLD_PRERM=1
    fi
    if [ "${1:-}" = "1" ] || { [ "${1:-}" = "configure" ] && [ -z "${2:-}" ]; } || [ -n "$APK" ] || [ -f "$REMOVED_MARK" ] || [ -n "$OLD_PRERM" ]; then
        # Enable for boot on a fresh install: rpm $1=1, or deb "configure" with
        # an empty $2 (deb "configure" ALSO fires on upgrades, which carry the
        # previous version in $2) or after a removal (the mark).  apk passes
        # the package version as $1, never "1"/"configure": the unit is
        # enabled on every run there, an upgrade included, which is
        # idempotent.
        systemctl enable unmask.service || true
    fi
    rm -f "$REMOVED_MARK"
    if [ "$SYSTEMD_HOST" = running ]; then
        # Regular files that earlier versions kept beside the log socket: the
        # lock of the running daemon (.serve.lock from 0.1.57 to 0.1.63 on
        # MariaDB; <the socket>.lock in 0.1.64's release candidates) and the
        # time of the reload timer's last reload (from 0.1.53).  systemd gives
        # what is in the directory to the unit's user again before each start,
        # and with SELinux enforcing it may not do so with a file there (RHEL 9
        # and 10): the restart below would leave no daemon, and nothing would
        # bring one back but the files' removal.  This version keeps no file
        # there (admin/cmd/unmask/serve_lock.go); its lock is a directory,
        # which rm leaves alone.  The timer's script is unmask-web-nginx's,
        # which this transaction may replace later: its postinstall takes the
        # timer's file away again.
        rm -f /run/unmask/.serve.lock /run/unmask/*.lock /run/unmask/.last-nginx-reload 2>/dev/null || true
        systemctl restart unmask.service 2>/dev/null || systemctl start unmask.service 2>/dev/null || true
        INIT_KIND=systemd
    else
        INIT_KIND="systemd, which does not run here"
    fi
elif command -v rc-service >/dev/null 2>&1 || [ -x /sbin/openrc-run ]; then
    # OpenRC (= Alpine 3.x / Gentoo).  symlink the OpenRC variant to /etc/init.d/unmask.
    ln -sf /usr/share/unmask/init/unmask.openrc /etc/init.d/unmask
    # rc-update add is unconditional, so boot-enable happens on every packager
    # including apk (= which passes the version string as $1, never "1").
    rc-update add unmask default 2>/dev/null || true
    # Before the (re)start: supervise-daemon gives the daemon the groups its
    # user has in /etc/group.
    join_worker_group
    # `restart` starts a stopped service (= fresh install) and replaces a
    # running one (= upgrade).  Do NOT narrow this to `start`: on an
    # already-running service that is a no-op, and an upgrade would keep the
    # old binary loaded.
    rc-service unmask restart 2>/dev/null || rc-service unmask start 2>/dev/null || true
    INIT_KIND=openrc
elif command -v chkconfig >/dev/null 2>&1 && [ -d /etc/rc.d/init.d ]; then
    # SysVinit (= RHEL 6 / CentOS 6: no systemd, no OpenRC).  Install the init
    # script, register it for boot, and start it on a fresh install (= parity
    # with the systemd `enable --now` branch above).  The matching uninstall
    # cleanup lives in preremove.sh.
    cp -f /usr/share/unmask/init/unmask.sysv /etc/rc.d/init.d/unmask
    chmod 0755 /etc/rc.d/init.d/unmask
    # The init script appends the daemon's output to /var/log/unmask.log, and
    # nothing rotated that file (systemd has the journal, OpenRC hands the
    # output to syslog).  The rotation is put in place once: a file of that
    # name already there is the operator's, or this one as they changed it,
    # and is left as it is.
    if [ -d /etc/logrotate.d ] && [ ! -e /etc/logrotate.d/unmask ]; then
        cp -f /usr/share/unmask/init/unmask.logrotate /etc/logrotate.d/unmask 2>/dev/null \
            && chmod 0644 /etc/logrotate.d/unmask 2>/dev/null || true
    fi
    chkconfig --add unmask 2>/dev/null || true
    chkconfig unmask on 2>/dev/null || true
    # Before the (re)start: runuser gives the daemon the groups its user has
    # in /etc/group.
    join_worker_group
    # restart (not condrestart) so a stopped-by-prior-remove daemon still
    # comes up.
    { service unmask restart 2>/dev/null || /etc/rc.d/init.d/unmask restart 2>/dev/null; } || \
    { service unmask start   2>/dev/null || /etc/rc.d/init.d/unmask start   2>/dev/null; } || true
    INIT_KIND=sysvinit
else
    INIT_KIND=manual
fi

# Optional one-shot mmdb fetch.  Off by default to keep package install
# 100% offline-friendly.  When the operator sets UNMASK_AUTO_INSTALL_MMDB=1
# (= "I am online and want geo features to work immediately") fire a quick
# install-ipgeo as the unmask user.  Failure is non-fatal (= bad
# connectivity should never abort an rpm install).
if [ "${UNMASK_AUTO_INSTALL_MMDB:-0}" = "1" ]; then
    echo "unmask: UNMASK_AUTO_INSTALL_MMDB=1 detected — fetching DB-IP Country Lite ..."
    install -d -o unmask -g unmask -m 0750 /var/lib/unmask/ipgeo 2>/dev/null || true
    if command -v runuser >/dev/null 2>&1; then
        runuser -u unmask -- /usr/sbin/unmask install-ipgeo -quiet 2>&1 \
            || echo "unmask: WARNING: install-ipgeo failed (offline? run \`unmask install-ipgeo\` later)"
    else
        # Alpine / minimal systems may lack runuser; fall back to su.
        # -s /bin/sh: the unmask service user's login shell is nologin, so a
        # plain `su unmask` fails on PAM-strict hosts; force a shell explicitly.
        su -s /bin/sh unmask -c "/usr/sbin/unmask install-ipgeo -quiet" 2>&1 \
            || echo "unmask: WARNING: install-ipgeo failed (offline? run \`unmask install-ipgeo\` later)"
    fi
fi

echo "unmask: install complete (init: ${INIT_KIND:-unknown})."
if [ "$SYSTEMD_HOST" = later ]; then
    if systemctl is-enabled unmask.service >/dev/null 2>&1; then
        echo "  The daemon was not started.  Its unit is enabled: it starts when what is being set up here boots (an image, a chroot)."
    else
        echo "  The daemon was not started, and its unit is not enabled:   systemctl enable unmask.service"
    fi
    echo "  Where no systemd is going to run, start it yourself, as the unmask user:   /usr/sbin/unmask serve"
    if [ "$CONFIG_MADE" = 1 ]; then
        echo "  $CONFIG and the setup token were made here: every host that boots from the image has the same"
        echo "  secrets, and whoever gets the image knows them.  Without $TOKEN_FILE in the image,"
        echo "  the daemon of each host makes a token of its own at its first start, and logs where it is."
    fi
fi
# The steps for the nginx side are for an install that is still being set up
# (SETUP_PENDING: the same test unmask-web-nginx's banner goes by).  They used
# to follow every upgrade too: "4. nginx -t && systemctl reload nginx", a few
# lines under a render that had just said whether anything was left to apply,
# on a host whose nginx had been wired for months.
if [ "$SETUP_PENDING" = 1 ]; then
    echo "  next steps (= on the nginx side):"
    echo "    1. install unmask-plugin-nginx: its postinstall places the 'load_module' line in nginx.conf, or says where to add it"
    echo "    2. add 'include /var/lib/unmask/nginx/http.inc;'    inside the http {} block"
    if nginx_is_packaged; then
        echo "       (= the unmask-web-nginx package auto-symlinks this as /etc/nginx/conf.d/00-unmask.conf)"
    else
        echo "       (= with an nginx built from source, the unmask-web-nginx package links it into"
        echo "          $OWN_HTTP_DIR, which nginx.conf includes once -- that package names the line)"
    fi
    echo "    3. add 'include /var/lib/unmask/nginx/server.inc;'  inside protected server {} blocks"
    if [ "$SYSTEMD_HOST" = later ]; then
        echo "    4. nginx -t"
    elif [ "$INIT_KIND" = "systemd" ]; then
        echo "    4. nginx -t && systemctl reload nginx"
    elif [ "$INIT_KIND" = "sysvinit" ]; then
        echo "    4. nginx -t && service nginx reload"
    else
        echo "    4. nginx -t && reload nginx (= the service-management command depends on the environment)"
    fi
    echo ""
    echo "  edit configuration from the web UI:  https://<your-host>/unmask/admin/settings/"
    if [ -n "$SYSTEMD_HOST" ]; then
        echo "  after saving, run  systemctl reload nginx  to apply (= unmask itself does not need a restart)."
    elif [ "$INIT_KIND" = "sysvinit" ]; then
        echo "  after saving, run  service nginx reload  to apply (= unmask itself does not need a restart)."
    fi
fi

# Last, so that it is what is on the screen when the upgrade returns.
if [ -n "$SCHEMA_NOTICE" ]; then
    printf '%s\n' "$SCHEMA_NOTICE"
fi
