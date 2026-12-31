#!/bin/sh
# place-module.sh -- pick + place the unmask nginx native module for the host
# nginx.  Shipped on-disk at /usr/share/unmask/plugin/place-module.sh and run by
# BOTH the unmask-plugin-nginx postinstall AND unmask-place-module.service,
# which nginx.service wants and starts after (the drop-in
# 10-unmask-repick.conf).  Running it before every nginx start is what
# closes the host-nginx-upgrade .so orphan: when the host upgrades nginx, the
# matching bundled .so is re-picked -- or, if none matches the new version, the
# wiring is fail-safe-stripped (disable_unmask_module) so nginx still starts
# WITHOUT the module instead of dying on an ABI-incompatible load_module.
# Idempotent.  Exits 0 when a module is in place for the host's nginx once it
# returns (placed now, already there unchanged, or -- where the new one cannot
# be written -- one from before that this nginx still loads) and 1 when none
# is: no nginx to place one for, an nginx that cannot read unmask's
# configuration (nginx_missing), no bundled module for its version, a modules
# path that cannot be written, musl without gcompat, a configuration of
# unmask's that nginx -t refuses, so that the module was taken out again
# (verify_or_disable).  The systemd unit prefixes the call with '-' and
# nginx.service only wants that unit, so that 1 never blocks an nginx start;
# it is for the plugin postinstall, which then says that nothing is in place,
# and for whoever reads the journal.  `--verify` exits 1 when it leaves nginx
# without the module for that last reason -- 3 when the nginx that is running is
# to be restarted all the same (module_out_say) -- and 0 otherwise.
#
# Only systemd hosts get the automatic per-start re-pick (via the drop-in).
# Non-systemd hosts (Alpine OpenRC -- which ships no nginx service at all -- and
# SysV) have no equivalent hook, so after upgrading the host nginx, re-run this
# script manually, or call it from the nginx service's pre-start (OpenRC
# start_pre) so every start re-picks.  The plugin postinstall prints the same
# reminder on non-systemd installs.
#
# Flow:
#   1. Get the host nginx version (= X.Y.Z) from `nginx -v`.
#   2. Look up the host nginx's libcrypto dependency to determine the
#      OpenSSL ABI (= 1.0, 1.1, 3 or 4).  An nginx on another one (a LibreSSL,
#      an OpenSSL of tomorrow) is an nginx without a module: as in 3.
#   3. Find /usr/share/unmask/plugin/{openssl10,openssl11,openssl3,openssl4,glibc212}/ngx_http_unmask_module-X.Y.Z.so
#      built for exactly the host's version (= host 1.18.0 -> -1.18.0.so under
#      the matching ABI dir).  nginx loads no other: a module with the version
#      number of a neighbouring patch release is refused at start.
#      None, and the host's nginx is a later patch release than one there is a
#      module for (an nginx newer than this package) -> that module gets this
#      nginx's number, and is placed once this nginx has been run with it and
#      gave the right answers (adopt_bundled).
#      None at all, or that nginx failed the trial -> say which version is
#      missing and the ways out, then disable_unmask_module (= strip the
#      module, re-render the configuration without it so nginx still starts)
#      + exit 1.
#   4. Extract --modules-path= from `nginx -V`.
#   5. Copy the chosen .so to $modules_path/ngx_http_unmask_module.so —
#      or, when the modules path is unwritable (immutable /usr, ostree-style
#      distros), to /var/lib/unmask/plugin/ and point load_module there.
#      Neither can be written (a full disk) -> the module from before stays if
#      this nginx loads it, and is taken out as in 3 if not (place_none).
#   6. restorecon if selinux is in use.
#   7. Place the load_module line, and note where it and the .so went
#      (wired_record): the fail-safe and the package's removal take them away
#      from there (unwire_module).
#
# Arguments:
#   (none)            the run above: pick, place, check.
#   --verify          only the check at the end (the web-nginx postinstall).
#   --nginx-changed   the binary of an nginx built from source changed or
#                     went: take the module out and render the include files
#                     with nothing in them (see go_inert).  Run by the watch,
#                     unmask-nginx-binary.path.
#   --nginx-building  another nginx is being compiled under the prefix of an
#                     nginx built from source: the same, for as long as that
#                     lasts, and the run above when it is over (see
#                     build_watch).  Run by the second watch,
#                     unmask-nginx-build.path.

PLUGIN_BASE=/usr/share/unmask/plugin
SO_NAME=ngx_http_unmask_module.so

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

# The configuration this run reads -- and, where it is a distribution's,
# writes to.  SELFBUILT_NGINX=1 is the nginx whose files are left alone.
NGINX_CONF=$(nginx_conf_path)
SELFBUILT_NGINX=0
[ "$NGINX_CONF" = "$PACKAGED_NGINX_CONF" ] || SELFBUILT_NGINX=1
# Fallback .so home for hosts whose /usr is read-only at runtime (Fedora
# Silverblue / ostree and friends).  The distro-conventional modules path is
# still preferred when writable: it inherits the right SELinux label and
# matches what nginx tooling expects.
FALLBACK_SO_DIR=/var/lib/unmask/plugin
# Breadcrumb dropped when the fail-safe strips the module (no bundled .so for
# the host nginx, or nginx -t failed referencing unmask).  Two readers: `unmask
# doctor` surfaces it so an operator sees protection is OFF rather than assuming
# install-and-go worked, and `unmask render-nginx` renders the DEGRADED
# configuration while it exists -- http.inc without the module's directives
# (its variables defined empty), server.inc without the ban and deny gates,
# protect.inc inert -- so a vhost that includes server.inc still starts and the
# admin UI stays reachable.  Cleared on the next successful `nginx -t` with the
# module wired, which also renders the full configuration again.
FAILSAFE_MARKER=/var/lib/unmask/nginx/.native-failsafe
# Whether the module was out before this run already (module_out_say).
WAS_OUT=0
[ ! -e "$FAILSAFE_MARKER" ] || WAS_OUT=1
# The libcrypto of an nginx the bundle has no modules for, once that is known.
OTHER_OPENSSL=""
# Whether module_out_say has asked for a restart of nginx.
RESTART_NOW=0
# The http.inc auto-load symlink the two postinstalls create (= see the wiring
# step below for the http.d variant, and for a self-built nginx's).
HTTP_INC_LINKS="/etc/nginx/conf.d/00-unmask.conf /etc/nginx/http.d/00-unmask.conf $OWN_HTTP_DIR/00-unmask.conf"
# Every link the packages put into an http include directory: http.inc, and
# unmask-web-nginx's two -- the daemon's upstream and the forward-auth LB
# gate.  $WEB_PACKAGE_SIGN is a file only that package ships.
HTTP_LINK_NAMES="00-unmask.conf 00-unmask-upstream.conf zz-unmask-fa-lbtrust.conf"
HTTP_LINK_DIRS="/etc/nginx/conf.d /etc/nginx/http.d $OWN_HTTP_DIR"
WEB_PACKAGE_SIGN=/usr/share/unmask/nginx-reload-if-stale.sh

# Hooks the unit test (place-module_test.sh) overrides; the defaults are the
# real thing.
#   _pm_render        : `unmask render-nginx`, quietly.  Non-zero when there is
#                       no unmask binary or the render failed.  Reads the marker
#                       itself: degraded while it exists, full once it is gone.
#   _pm_nginx_t       : `nginx -t`, output on stdout.
#   _pm_strip_module  : remove the load_module wiring and the .so.
#   _pm_module_wired  : 0 when a module .so is in place for nginx to load.
#   _pm_http_link     : link http.inc where nginx reads it, unless it does.
_pm_render() {
    [ -x /usr/sbin/unmask ] || return 1
    /usr/sbin/unmask render-nginx >/dev/null 2>&1
}
_pm_nginx_t() { nginx_test -t 2>&1; }
_pm_strip_module() { unwire_module strip; }
_pm_module_wired() {
    mp=$(nginx -V 2>&1 | tr ' ' '\n' | sed -n 's|^--modules-path=||p' | head -1)
    { [ -n "$mp" ] && [ -e "$mp/$SO_NAME" ]; } || [ -e "$FALLBACK_SO_DIR/$SO_NAME" ] || [ -e "$OWN_SO_DIR/$SO_NAME" ]
}
_pm_http_link() {
    _pl_dir=$(http_inc_dir)
    [ ! -d "$_pl_dir" ] || [ -e "$_pl_dir/00-unmask.conf" ] || _pm_stands_in http || http_inc_link "$_pl_dir"
}

# ---- an nginx built from source that is built again ----
# A distribution replaces its nginx through the package manager and starts it
# through its service, where this script runs first (the drop-in) and picks
# the module for the new build.  An nginx built from source has other ways:
# a hosting panel removes the old build, installs another -- a version of its
# choosing, with or without --with-compat -- puts an nginx.conf in place (a
# new one, or a copy it kept, with or without the two include lines) and runs
# `nginx -t` on the result itself, before it starts anything.  When that test
# fails the panel stops there, and no nginx runs.  It fails on a module built
# for the old binary, and on a server block that includes unmask's server.inc
# while the http directory that defines what it names is not included.
#
# So for such an nginx the module is taken out, and what the server blocks
# include is rendered with nothing in it (go_inert), the moment its binary
# changes or goes: a systemd path unit watches the file and runs this script
# with --nginx-changed.  Whatever build and nginx.conf come next, they load.
# The way back is the ordinary run of this script -- before every start of
# nginx's service, from the packages, by hand: it places the module for the
# build that is there, and the full configuration is rendered again once the
# two include lines are in nginx.conf and nginx -t passes with them.

# The nginx binary the module on disk was placed for ("<sha256>  <path>").
NGINX_BIN_NOTE=/var/lib/unmask/plugin/.nginx-binary
# The watch on that file: written here, enabled by the package's postinstall,
# removed with the package.  Its service is shipped (unmask-nginx-binary.service).
WATCH_UNIT=/etc/systemd/system/unmask-nginx-binary.path
SYSTEMD_RUN_DIR=/run/systemd/system
# One run of this script at a time: the watch can fire while nginx's service
# is starting.
PM_LOCK=/run/unmask-place-module.lock

# _pm_lock: wait for the lock and hold it, on descriptor 9, until this shell
# ends.  What runs under it is written { ... } 9>&-: the shell keeps a copy of
# the descriptor, and the lock with it, and no command it starts is given
# either.  nginx above all: SELinux does not let nginx's domain have the file,
# and each nginx -v, -V, -t and -T of a run left a line in the audit log.
_pm_lock() {
    command -v flock >/dev/null 2>&1 || return 0
    # Asked in a subshell first: a redirection that fails on `exec` itself
    # ends the shell (not root, no /run).  Without the lock the run goes on.
    # Root's alone, one that is there already as well: who can open the file
    # can hold the lock, and with it every start of nginx for a minute.
    ( umask 077; : >> "$PM_LOCK" && chmod 0600 "$PM_LOCK" ) 2>/dev/null || return 0
    exec 9>>"$PM_LOCK"
    # A minute at the most.  Not flock's own -w: BusyBox's has none, refused
    # it, and the run went on without the lock.
    _pk_n=0
    until flock -n 9 2>/dev/null || [ "$_pk_n" -ge 60 ]; do
        sleep 1
        _pk_n=$((_pk_n + 1))
    done
}

# nginx_bin_real: the nginx on PATH as a file, its links followed (a panel
# puts a link into /usr/bin).  Fails when there is none.
nginx_bin_real() {
    _br=$(command -v nginx 2>/dev/null) || return 1
    case "$_br" in
        /*) ;;
        *)  return 1 ;;
    esac
    _br_l=$(readlink -f "$_br" 2>/dev/null)
    [ -n "$_br_l" ] && _br=$_br_l
    [ -f "$_br" ] || return 1
    echo "$_br"
}

# nginx_bin_id <file>: what tells one build from another.
nginx_bin_id() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# same_bytes <a> <b>: 0 when the two files hold the same bytes.  cmp comes
# with diffutils, which a minimal image leaves out (the AlmaLinux and Rocky
# container images do); there every upgrade replaced a module that had not
# changed and asked for an nginx restart.  sha256sum stands in for it.  A
# file that cannot be read is never the same as another.
same_bytes() {
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$1" "$2"
        return
    fi
    _sb_a=$(nginx_bin_id "$1")
    _sb_b=$(nginx_bin_id "$2")
    [ -n "$_sb_a" ] && [ "$_sb_a" = "$_sb_b" ]
}

# nginx_bin_now: the nginx on PATH, the way the note names a build.  Nothing
# when there is none.
nginx_bin_now() {
    _bw=$(nginx_bin_real) || return 0
    echo "$(nginx_bin_id "$_bw")  $_bw"
}

# nginx_bin_note: note the build the module is now in place for.  Written the
# way the other note is (wired_record): beside it, then renamed.
nginx_bin_note() {
    _bn_new=$(nginx_bin_now)
    [ -n "$_bn_new" ] || return 0
    [ "$(cat "$NGINX_BIN_NOTE" 2>/dev/null)" = "$_bn_new" ] && return 0
    mkdir -p "${NGINX_BIN_NOTE%/*}" 2>/dev/null || return 0
    _bn_tmp="$NGINX_BIN_NOTE.tmp.$$"
    rm -f "$_bn_tmp" 2>/dev/null
    if ( set -C; printf '%s\n' "$_bn_new" > "$_bn_tmp" ) 2>/dev/null; then
        mv -f "$_bn_tmp" "$NGINX_BIN_NOTE" 2>/dev/null || rm -f "$_bn_tmp" 2>/dev/null
    fi
    return 0
}

# includes_note: what this run found of the two include lines, for `unmask
# doctor`.  The daemon's user often cannot read the nginx.conf of an nginx
# built from source (a panel keeps it to root), and then doctor could only
# say that it does not know.  "ok", or "missing: main http"; the file's time
# is when this was looked at.
INCLUDES_NOTE=/var/lib/unmask/plugin/.nginx-includes
includes_note() {
    if _pm_scope_included; then
        _in_new=ok
    else
        _in_new="missing: $(own_includes_missing | tr '\n' ' ' | sed 's/ $//')"
    fi
    mkdir -p "${INCLUDES_NOTE%/*}" 2>/dev/null || return 0
    _in_tmp="$INCLUDES_NOTE.tmp.$$"
    rm -f "$_in_tmp" 2>/dev/null
    if ( set -C; printf '%s\n' "$_in_new" > "$_in_tmp" ) 2>/dev/null; then
        mv -f "$_in_tmp" "$INCLUDES_NOTE" 2>/dev/null || rm -f "$_in_tmp" 2>/dev/null
    fi
    return 0
}

# The last trial of a module built for an earlier patch release
# (adopt_bundled): with which nginx, when, what came of it.  `unmask
# try-module` writes and reads it, and `unmask doctor` says from it which
# module this nginx runs.  It goes when a module built for this very nginx is
# placed.
TRIED_NOTE=/var/lib/unmask/plugin/.module-tried

# nginx_bin_same: 0 when the nginx on PATH is the build the note names.
nginx_bin_same() {
    _bs_was=$(cat "$NGINX_BIN_NOTE" 2>/dev/null)
    [ -n "$_bs_was" ] && [ "$(nginx_bin_now)" = "$_bs_was" ]
}

# ---- the build that is tested before it replaces the one in use ----
# aaPanel's Update goes the other way round.  It compiles the new version in
# <prefix>/src, runs that build's `nginx -t` on the configuration in use as
# soon as it is linked, and only then stops nginx and replaces its binary.
# On a module placed for the version in use the test fails ("version 1030007
# instead of 1030009") and the panel gives the update up, with nothing for
# the watch above to see: the binary it looks at never changed.
#
# So a second watch waits for the first object file such a build compiles
# (nginx_build_object).  nginx's Makefile gets to it when OpenSSL is done,
# which is most of the time a build takes, and links once the last of some
# two hundred is: some seconds later on a fast machine, a minute or more on a
# small one, and taking the module out needs one or two.  It stays out until
# the build is over, and the ordinary run then places it for the nginx that
# is there -- the new one, or the one from before when the build failed
# (build_watch).
#
# Not for a build the module could not be placed for afterwards: a version
# this plugin has none for and none to try either (adoptable), or one
# configured without what the nginx in use has and the module needs
# (nginx_build_refused).  The test stops such an update as it always did,
# with the nginx in use and its protection as they are; stepping aside would
# let it through and leave the sites without unmask, and whoever clicked
# Update is looking at the panel, not at the admin's alarm.
#
# The nginx that is running notices nothing of it: it keeps the module and
# the configuration it has loaded, and only a reload in that time would read
# the empty files.  The marker tells the two apart.  With its `building:`
# line the daemon raises no alarm and asks for no reload, and the reload
# timer waits; once nginx has loaded the empty files the line goes, and what
# is left is the fail-safe's marker like any other.
BUILD_WATCH_UNIT=/etc/systemd/system/unmask-nginx-build.path
PROC_DIR=/proc
BUILD_POLL=1            # seconds between two looks at the build
BUILD_WAIT_MAX=3600     # and how many of them it is given

# nginx_build_object: the file that says a build has come to nginx itself,
# for a build under this nginx's own prefix.
nginx_build_object() {
    _bo=$(_nl_nginx_v | tr ' ' '\n' | sed -n 's|^--prefix=||p' | head -1)
    [ -n "$_bo" ] || _bo=/usr/local/nginx
    # The directory itself where a link leads to it (/www on a disk of its
    # own): the processes that work in it are found by that name.
    _bo_l=$(readlink -f "$_bo" 2>/dev/null)
    echo "${_bo_l:-$_bo}/src/objs/src/core/nginx.o"
}

# nginx_source_version <dir>: the version of the nginx source in it.
nginx_source_version() {
    sed -n 's/^#define[[:space:]]*NGINX_VERSION[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' "$1/src/core/nginx.h" 2>/dev/null | head -1
}

# list_versions <plugin-dir>: the nginx versions the bundle under plugin-dir
# carries a module for, newest first.
list_versions() {
    ls -1 "$1"/ngx_http_unmask_module-*.so 2>/dev/null | \
        sed -n 's|.*/ngx_http_unmask_module-\(.*\)\.so$|\1|p' | \
        sort -V -r
}

# adoptable <plugin-dir> <version>: the newest release before <version>, of
# the same branch, that there is a module for; nothing when there is none, or
# no `unmask` to try it with.
adoptable() {
    [ -x /usr/sbin/unmask ] || return 0
    list_versions "$1" | while read -r _ad_v; do
        [ "${_ad_v%.*}" = "${2%.*}" ] && [ "${_ad_v##*.}" -lt "${2##*.}" ] 2>/dev/null || continue
        echo "$_ad_v"
        break
    done
}

# try_module <argument ...>: `unmask try-module` with those.  What it printed
# is in TRIAL_OUT and, when it did not work out, the reason in TRIAL_SAID: its
# last line, less the time and the command's name.
TRIAL_OUT=""
TRIAL_SAID=""
try_module() {
    _tm_rc=0
    TRIAL_OUT=$(/usr/sbin/unmask try-module "$@" 2>&1) || _tm_rc=$?
    TRIAL_SAID=""
    case "$_tm_rc" in
        0) return 0 ;;
        2) TRIAL_SAID="/usr/sbin/unmask is not of this version and does not know the trial: update the unmask package as well" ;;
        *) TRIAL_SAID=$(printf '%s\n' "$TRIAL_OUT" | sed -e 's|^[0-9/]* [0-9:]* try-module: ||' -e '/^[[:space:]]*$/d' | tail -n 1 | cut -c1-300) ;;
    esac
    # Killed, by a host out of memory for one: it could say nothing.
    [ -n "$TRIAL_SAID" ] || TRIAL_SAID="the trial was cut off (it ended with $_tm_rc); the next run of this script makes another"
    return 1
}

# nginx_build_refused <dir> <nginx in use>: why the module could not be placed
# for the build in it, and what to do about it, a line each; nothing when it
# could, or when the source does not say.  nginx's configure has left both
# answers there by the time anything is compiled.  An option the nginx in use
# does without is none to ask of the next one: that nginx takes the module as
# it is.
#
# A build newer than this plugin gets the module of the release before it, if
# that passes a trial -- which can be made once the build is in place, and the
# nginx with the protection gone.  So the one in use is tried now, with the
# module it has: where that fails, the next one of the same making is not let
# through on the chance.
nginx_build_refused() {
    _bx_ver=$(nginx_source_version "$1")
    if [ -n "$_bx_ver" ] && ! ls "$PLUGIN_BASE"/*/"${SO_NAME%.so}-$_bx_ver.so" >/dev/null 2>&1; then
        _bx_why="this plugin has no module for nginx $_bx_ver"
        if [ -n "$(for _bx_d in "$PLUGIN_BASE"/*/; do adoptable "$_bx_d" "$_bx_ver"; done)" ]; then
            if [ ! -f "$OWN_SO_DIR/$SO_NAME" ] || try_module -nginx "$2" -module "$OWN_SO_DIR/$SO_NAME"; then
                _bx_why=""
            else
                _bx_why="$_bx_why, and the nginx in use does not pass the trial that one built for an earlier release needs ($TRIAL_SAID)"
            fi
        fi
        if [ -n "$_bx_why" ]; then
            echo "$_bx_why"
            echo "Update unmask-plugin-nginx first, then nginx."
            return 0
        fi
    fi
    _bx_new=$(sed -n 's/^#define NGX_CONFIGURE //p' "$1/objs/ngx_auto_config.h" 2>/dev/null | head -1)
    [ -n "$_bx_new" ] || return 0
    _bx_now=$(_nl_nginx_v)
    for _bx_o in --with-compat --with-http_realip_module; do
        case "$_bx_new" in *"$_bx_o"*) continue ;; esac
        case "$_bx_now" in *"$_bx_o"*) ;; *) continue ;; esac
        echo "it is configured without $_bx_o, which the nginx in use has and unmask needs"
        echo "Add $_bx_o to its configure line (in a hosting panel, to the modules it compiles nginx with) and build it again."
        return 0
    done
}

# proc_links <cwd|exe> <path>: the processes whose link of that name leads to
# <path> -- to it or, for a directory, into it -- one number per line.  A
# file or directory that is gone by now ("(deleted)") is not the one there.
proc_links() {
    ls -ln "$PROC_DIR"/[0-9]*/"$1" 2>/dev/null | awk -v d="$2" '
        {
            i = index($0, " -> ")
            to = substr($0, i + 4)
            if (i == 0 || to ~ / [(]deleted[)]$/) next
            if (to != d && index(to, d "/") != 1) next
            n = split(substr($0, 1, i - 1), w, "/")
            print w[n - 1]
        }'
}

# proc_args <pid>: its command line, an argument a line.
proc_args() { { tr '\0' '\n' < "$PROC_DIR/$1/cmdline"; } 2>/dev/null; }

# build_running <dir>: 0 while somebody is at work in <dir>.  The panel's
# script is from the first step to the last: it changes into the directory to
# configure, and make, the test and the restart are run from there.  Two kinds
# of process are not: a shell with nothing to run (no script, no -c), which is
# somebody's terminal, and an nginx that was started from there.
build_running() {
    for _br_p in $(proc_links cwd "$1"); do
        proc_args "$_br_p" | awk '
            NR == 1 {
                if ($0 ~ /^nginx: /) exit
                sub(/^-/, ""); sub(/.*\//, "")
                if ($0 ~ /^[a-z]*sh$/) next
                run = 1; exit
            }
            $0 != "" && ($0 !~ /^-/ || $0 ~ /^-[a-zA-Z]*c/) { run = 1; exit }
            END { exit !run }' && return 0
    done
    return 1
}

# nginx_runs_module <binary>: whether the nginx that runs from that file has
# the module loaded -- 0 yes, 1 no, 2 none runs (or it cannot be told).  Its
# master maps the module's file for as long as the configuration it runs on
# names it, and is called "master process" once it has read that.
nginx_runs_module() {
    [ -n "$1" ] || return 2
    for _nr_p in $(proc_links exe "$1"); do
        case "$(proc_args "$_nr_p")" in
            "nginx: master process"*) ;;
            *) continue ;;
        esac
        case "$(cat "$PROC_DIR/$_nr_p/maps" 2>/dev/null)" in
            "") ;;                      # not to be read
            *"/${SO_NAME%.so}"*) return 0 ;;    # under a name of the operator's as well
            *) return 1 ;;
        esac
    done
    return 2
}

# nginx_masters: the master processes of the nginx on this host, a number a
# line.  One in a container is in /proc too, in a PID namespace of its own:
# that is another nginx.
nginx_masters() {
    _nm_ns=$(readlink "$PROC_DIR/self/ns/pid" 2>/dev/null)
    for _nm_f in $(grep -l '^nginx: master process' "$PROC_DIR"/[0-9]*/cmdline 2>/dev/null); do
        _nm_d=${_nm_f%/cmdline}
        [ "$(readlink "$_nm_d/ns/pid" 2>/dev/null)" = "$_nm_ns" ] && echo "${_nm_d##*/}"
    done
    return 0
}

# nginx_has_module [musl]: 0 when an nginx that is running has unmask's module
# loaded, whatever has become of its file since.  musl (Alpine) unmaps nothing
# at a reload: there the module stays in the memory map after a reload took it
# out of the configuration, so 0 says only that nginx had it at its start or
# at a reload since.  With the argument, 0 for such an nginx alone.
nginx_has_module() {
    for _nh_p in $(nginx_masters); do
        grep "/${SO_NAME%.so}" "$PROC_DIR/$_nh_p/maps" >/dev/null 2>&1 || continue
        [ "${1:-}" != musl ] || grep '/ld-musl-' "$PROC_DIR/$_nh_p/maps" >/dev/null 2>&1 || continue
        return 0
    done
    return 1
}

# nginx_dies_of_module <soname>: 0 when one has the module and that libcrypto
# loaded, which the module is not built for (see "Not one the bundle has
# modules for" below).
nginx_dies_of_module() {
    for _nd_p in $(nginx_masters); do
        grep "/${SO_NAME%.so}" "$PROC_DIR/$_nd_p/maps" >/dev/null 2>&1 || continue
        grep -F "/$1" "$PROC_DIR/$_nd_p/maps" >/dev/null 2>&1 && return 0
    done
    return 1
}

# nginx_has_old_module <file>: 0 when one has a module loaded that is not the
# one in <file>: an update put another in its place, and nginx has not been
# restarted since -- a reload keeps the module it has.  A file that was
# replaced shows as "(deleted)" in the master's memory map.  The same module
# put there again shows so too, and needs nothing: what is mapped is compared
# with the file, and where that cannot be read it counts as another.
#
# musl (Alpine) maps the new file at a reload, beside the one from before --
# and nginx goes on with the first it loaded all the same, because that is
# where the symbols of the new one are found.  So there is no going by a file
# that is mapped as it is now, and every copy that was replaced is compared.
nginx_has_old_module() {
    for _no_p in $(nginx_masters); do
        for _no_a in $(awk -v m="/${SO_NAME%.so}" '/ [(]deleted[)]$/ && index($0, m) && !seen[$4 " " $5]++ { print $1 }' "$PROC_DIR/$_no_p/maps" 2>/dev/null); do
            same_bytes "$PROC_DIR/$_no_p/map_files/$_no_a" "$1" 2>/dev/null || return 0
        done
    done
    return 1
}

# nginx_bin_stat: the binary's directory entry.  It changes whenever another
# build is put there, and costs nothing to look at.
nginx_bin_stat() {
    _bt=$(nginx_bin_real) || return 0
    ls -lin "$_bt" 2>/dev/null
}

# watch_put <unit file> <its text>: write the unit; 1 when it is there like
# that already, or cannot be written.
watch_put() {
    [ "$(cat "$1" 2>/dev/null)" = "$2" ] && return 1
    printf '%s\n' "$2" > "$1" 2>/dev/null || return 1
    chmod 0644 "$1" 2>/dev/null
    return 0
}

# watch_unit_write: the path units for this nginx -- one for its binary, one
# for a build under its prefix -- where there is a systemd to run them.  Each
# is written, and switched on, only when it would differ from the one there
# (this runs before every nginx start, where the files are as a rule the same
# and nothing is done).  Switched on from here and not only from the
# package's postinstall: the nginx may be installed after the plugin, or be
# one the plugin refused and that was then built again, and the first run to
# see it is the one inside the start of nginx's service.  Nothing waits on
# nginx there: the path units have no ordering against it.
watch_unit_write() {
    [ -d "$SYSTEMD_RUN_DIR" ] || return 0
    _wu_bin=$(nginx_bin_real) || return 0
    _wu_units=""
    if watch_put "$WATCH_UNIT" "# Written by unmask-plugin-nginx (place-module.sh) for an nginx built from
# source, and removed with the package.  When that nginx's binary changes or
# goes -- a rebuild, a hosting panel installing another version -- unmask
# takes its module out and renders its include files empty, so that the next
# build loads its configuration whatever it is.  The module is placed again
# before nginx's service starts.  See place-module.sh.
[Unit]
Description=unmask: watch the binary of an nginx built from source

[Path]
PathChanged=$_wu_bin
Unit=unmask-nginx-binary.service

[Install]
WantedBy=multi-user.target"; then
        echo "  watch on $_wu_bin: $WATCH_UNIT"
        _wu_units=unmask-nginx-binary.path
    fi
    _wu_obj=$(nginx_build_object)
    if watch_put "$BUILD_WATCH_UNIT" "# Written by unmask-plugin-nginx (place-module.sh) for an nginx built from
# source, and removed with the package.  A hosting panel that updates nginx
# compiles the new version under the same prefix and tests it with the
# configuration in use before it replaces the binary.  The file named here is
# the first that build compiles of nginx itself: when it appears, unmask
# takes its module out of the configuration on disk until the build is over.
# The nginx that is running keeps what it has loaded.  See place-module.sh.
[Unit]
Description=unmask: watch for a build of nginx under the prefix of the one in use

[Path]
PathChanged=$_wu_obj
Unit=unmask-nginx-build.service

[Install]
WantedBy=multi-user.target"; then
        echo "  watch for a build in ${_wu_obj%/objs/*}: $BUILD_WATCH_UNIT"
        _wu_units="$_wu_units unmask-nginx-build.path"
    fi
    [ -n "$_wu_units" ] && command -v systemctl >/dev/null 2>&1 || return 0
    systemctl daemon-reload >/dev/null 2>&1 || true
    for _wu_u in $_wu_units; do
        systemctl enable "$_wu_u" >/dev/null 2>&1 || true
        systemctl --no-block restart "$_wu_u" >/dev/null 2>&1 || true
    done
}

# _pm_put <file> <text>: make <file>, one of those beside the marker, hold
# the text.
#
# Written to a new file beside it and renamed over the name: the directory is
# the unmask user's, and a symbolic link left at the name had this script --
# root, at every nginx start -- write into its target.  A disk without room
# for the text still takes a file with nothing in it, and that does as well
# for what is put here: the marker counts by being there, and an include file
# is to name nothing.
_pm_put() {
    _pp_tmp=$(mktemp "$1.XXXXXX" 2>/dev/null) || return 1
    printf '%s\n' "$2" 2>/dev/null > "$_pp_tmp" || printf '' > "$_pp_tmp"
    # A link to a directory would take the rename into that directory.
    [ -L "$1" ] && rm -f "$1" 2>/dev/null
    chmod 0644 "$_pp_tmp" 2>/dev/null && mv -f "$_pp_tmp" "$1" 2>/dev/null && return 0
    rm -f "$_pp_tmp" 2>/dev/null
    return 1
}

# _pm_marker <reason> [inert|refused] [<build dir>]: leave the fail-safe's
# marker.  With a second argument the render puts nothing into unmask's files
# that nginx could refuse: "inert" for an nginx that does not read unmask's
# http directory, "refused" for one that reads it and does not take what is in
# it, with the module out as well.  `unmask doctor` repeats the line up to the
# semicolon.  With a third argument, that an nginx is being built there and
# the one that runs still has the module loaded (build_watch).
_pm_marker() {
    mkdir -p "$(dirname "$FAILSAFE_MARKER")" 2>/dev/null
    _pm_put "$FAILSAFE_MARKER" "$(
        echo "native wiring stripped by place-module fail-safe ($(date 2>/dev/null))"
        [ -n "${1:-}" ] && echo "reason: $1"
        case ${2:-} in
            "") ;;
            refused) echo "inert: nginx refuses unmask's files without the module as well; they hold nothing it could refuse" ;;
            *) echo "inert: nginx does not read unmask's http directory; server.inc and protect.inc carry no directive" ;;
        esac
        [ -n "${3:-}" ] && echo "building: $3"
    )"
    return 0
}
_pm_marker_inert() { grep '^inert:' "$FAILSAFE_MARKER" >/dev/null 2>&1; }
# _pm_marker_inert_as: which of the two the marker has, for one written in its
# place.
_pm_marker_inert_as() {
    if grep '^inert: nginx refuses ' "$FAILSAFE_MARKER" >/dev/null 2>&1; then
        echo refused
    elif _pm_marker_inert; then
        echo inert
    fi
}
_pm_marker_building() { grep '^building:' "$FAILSAFE_MARKER" >/dev/null 2>&1; }

# _pm_out: 0 when go_inert has been here, and nothing was put back since.
_pm_out() {
    [ -e "$FAILSAFE_MARKER" ] && _pm_marker_inert &&
        [ ! -e "$OWN_SO_DIR/$SO_NAME" ] && [ ! -e "$OWN_MAIN_DIR/$LOAD_CONF" ]
}

# Whether a self-built nginx reads unmask's part of its configuration: the
# two include lines (own_includes_missing), or wiring of the operator's own
# that stands in for one -- a load_module they wrote for the module, an
# include of http.inc itself.  Both hold for a distribution's nginx, whose
# wiring is the packages' own.
#   _pm_http_included   : it reads http.inc.
#   _pm_scope_included  : it reads http.inc and loads the module.
# _pm_stands_in <main|http>: 0 when the operator's own line does that part.
_pm_stands_in() {
    _st_cfg=$(_nl_nginx_dump)
    [ -n "$_st_cfg" ] || _st_cfg=$(cat "$NGINX_CONF" 2>/dev/null)
    case $1 in
        main) _st_re='(^|[[:space:];{}])load_module[[:space:]].*ngx_http_unmask_module' ;;
        *)    _st_re="(^|[[:space:];{}])include[[:space:]]+[\"']?/var/lib/unmask/nginx/http[.]inc[\"']?[[:space:]]*;" ;;
    esac
    printf '%s\n' "$_st_cfg" | sed 's/#.*//' | grep -E "$_st_re" >/dev/null
}
_pm_http_included() {
    [ "${SELFBUILT_NGINX:-0}" = 1 ] || return 0
    own_includes_missing | grep '^http$' >/dev/null || return 0
    _pm_stands_in http
}
_pm_scope_included() {
    [ "${SELFBUILT_NGINX:-0}" = 1 ] || return 0
    for _sc_k in $(own_includes_missing); do
        _pm_stands_in "$_sc_k" || return 1
    done
    return 0
}

# _pm_own_wiring: 0 when anything of a self-built nginx's wiring is in place.
_pm_own_wiring() {
    [ -e "$OWN_SO_DIR/$SO_NAME" ] || [ -e "$OWN_MAIN_DIR/$LOAD_CONF" ] || [ -L "$OWN_HTTP_DIR/00-unmask.conf" ]
}

# go_inert <reason> [<build dir>]: take the module out and render what the
# server blocks include with nothing in it.  nginx -- whichever build, with
# whichever nginx.conf -- then loads its configuration as if unmask were not
# installed.
#
# Answers as the render did: when `unmask render-nginx` could not run (no
# binary, a database it cannot reach) the files are as they were, and the
# caller says so.  What was noted of this nginx's include lines for doctor
# goes too: the next nginx.conf is another file.  (Not while a build lasts:
# that one is for the nginx.conf in use.)
go_inert() {
    _pm_strip_module
    _pm_marker "$1" inert "${2:-}"
    [ -n "${2:-}" ] || rm -f "$INCLUDES_NOTE" 2>/dev/null
    _pm_render
}
# go_inert_say: what the caller prints after it.
go_inert_say() {
    if [ "$1" = 0 ]; then
        echo "  The module is out and unmask's include files carry nothing, so the next build loads its configuration"
        echo "  whatever it is.  Before nginx's service starts, the module is placed for that build; the full"
        echo "  configuration is rendered again once its nginx.conf carries the two include lines and nginx -t passes."
    else
        echo "  The module is out, but 'unmask render-nginx' could not run: unmask's include files are as they were."
        echo "  A server block that includes them may stop the next build from loading its configuration -- run"
        echo "    unmask render-nginx"
        echo "  once it can (see its error), or take the include lines out of the server blocks until then."
    fi
}

# build_watch: the run for a build under this nginx's prefix
# (--nginx-building).  Takes the module out, keeps it out while the build
# lasts, and ends in the ordinary run.  Holds the lock only while it takes it
# out: nginx's service may be started meanwhile, with the ordinary run before
# it.
build_watch() {
    _nb_obj=$(sed -n 's/^PathChanged=//p' "$BUILD_WATCH_UNIT" 2>/dev/null | head -1)
    _nb_dir=${_nb_obj%/objs/src/core/nginx.o}
    _nb_was=$(nginx_bin_now)
    _nb_bin=${_nb_was#*  }
    # No build: the watch sees the file go as well, when the directory is
    # cleared, and nobody may be at work in it.  Or one that is in place
    # already, with nothing left to make way for.  A run that was cut short
    # has left its marker; what it began ends here.
    if [ -z "$_nb_obj" ] || [ ! -e "$_nb_obj" ] || ! build_running "$_nb_dir" ||
       { [ -n "$_nb_was" ] && same_bytes "$_nb_dir/objs/nginx" "$_nb_bin"; }; then
        ! _pm_marker_building || sh "$0"
        return 0
    fi
    _nb_ver=$(nginx_source_version "$_nb_dir")
    echo "unmask-plugin-nginx: an nginx${_nb_ver:+ $_nb_ver} is being built in $_nb_dir."
    # One the module could not be placed for (above): nothing is taken out.
    _nb_why=$(nginx_build_refused "$_nb_dir" "$_nb_bin")
    if [ -n "$_nb_why" ]; then
        echo "  Nothing is changed for it: $(printf '%s\n' "$_nb_why" | head -1)."
        echo "  A panel that tests the new build with the configuration in use stops there (\"version N instead of M\")"
        echo "  and keeps the nginx that runs, with unmask."
        echo "  $(printf '%s\n' "$_nb_why" | tail -1)"
        ! _pm_marker_building || sh "$0"
        return 0
    fi
    _nb_stat=$(nginx_bin_stat)
    _nb_new=""          # another build is in place
    _nb_outs=0          # how often this run has taken the module out
    _nb_hold=0          # looks since it was found put back
    _nb_had=""          # the nginx that runs has the module loaded
    _nb_idle=0          # looks since somebody was at work
    _nb_t=0
    while [ "$_nb_t" -lt "$BUILD_WAIT_MAX" ] && [ "$_nb_idle" -lt 2 ]; do
        if [ -z "$_nb_new" ] && [ "$(nginx_bin_stat)" != "$_nb_stat" ] && [ "$(nginx_bin_now)" != "$_nb_was" ]; then
            _nb_new=1
            echo "unmask-plugin-nginx: the new build is in place; what is wired from here on is for that one."
        fi
        [ -n "$_nb_new" ] || build_watch_look
        sleep "$BUILD_POLL"
        _nb_t=$((_nb_t + 1))
        if build_running "$_nb_dir"; then _nb_idle=0; else _nb_idle=$((_nb_idle + 1)); fi
    done
    if [ "$_nb_idle" -lt 2 ]; then
        echo "unmask-plugin-nginx: the build in $_nb_dir has not ended; it is not waited for any longer."
    else
        echo "unmask-plugin-nginx: the build in $_nb_dir is over."
    fi
    sh "$0"
    # What that run could not put back is out for another reason than a build
    # from here on, and that is an alarm.
    ! _pm_marker_building ||
        _pm_marker "the module was taken out for a build of nginx and could not be put back after it; run: sh $PLUGIN_BASE/place-module.sh" inert
    if [ -z "$_nb_new" ]; then
        nginx_runs_module "$_nb_bin"
        if [ $? = 1 ]; then
            echo "unmask-plugin-nginx: the nginx that runs has loaded its configuration without the module:"
            echo "  reload it (nginx -t, then nginx -s reload), or it goes on WITHOUT unmask."
        fi
    fi
    return 0
}
# build_watch_look: one look while the binary in use is the one from before.
build_watch_look() {
    nginx_runs_module "$_nb_bin"
    _nb_run=$?
    if ! _pm_out || { [ "$_nb_outs" = 0 ] && _pm_marker_building; }; then
        # Not out yet (or a run that was cut short had begun it).  Or put
        # back since: nginx's service is being started, and the ordinary run
        # comes before it -- then not again before that nginx has read its
        # configuration, ten looks at the most when it does not come up.
        if [ "$_nb_outs" -gt 0 ] && [ "$_nb_run" != 0 ] && [ "$_nb_hold" -lt 10 ]; then
            _nb_hold=$((_nb_hold + 1))
            return
        fi
        [ "$_nb_outs" -lt 20 ] || return 0      # it does not stay out: let be
        _nb_outs=$((_nb_outs + 1))
        _nb_hold=0
        (
            _pm_lock
            {
                # Unless the one that had the lock was placing it for the new build.
                [ "$(nginx_bin_stat)" = "$_nb_stat" ] || exit 0
                # Where nginx runs without the module already (the fail-safe has
                # it out, or it was not started again since the install) the sites
                # are without unmask, build or no build: that marker is an alarm.
                if [ "$_nb_run" = 1 ]; then
                    go_inert "nginx runs without unmask, and another one is being built in $_nb_dir; the module is placed again when that is over"
                else
                    go_inert "an nginx is being built in $_nb_dir; the module is placed again when that is over" "$_nb_dir"
                fi
                build_watch_say $? "$_nb_run"
            } 9>&-
        )
    elif [ "$_nb_run" = 1 ] && [ -n "$_nb_had" ]; then
        # Reloaded in between: what nginx runs on now is without unmask.
        # The marker says so from here on -- the alarm is the daemon's.
        _nb_had=""
        (
            _pm_lock
            {
                ! _pm_out || _pm_marker "nginx was reloaded while another one is being built in $_nb_dir; it runs without unmask until it is reloaded or started again after that" inert
            } 9>&-
        )
        echo "unmask-plugin-nginx: nginx was reloaded while the module is out: it runs WITHOUT unmask for now."
    fi
    [ "$_nb_run" != 0 ] || _nb_had=1
}
# build_watch_say <what go_inert answered> <what nginx_runs_module did>: what
# it prints after taking the module out.
build_watch_say() {
    if [ "$1" = 0 ]; then
        echo "  The module is out of the configuration on disk, and unmask's include files carry nothing, so the new"
        echo "  build's nginx -t passes with them.  When the build is over the module is placed for the nginx that is there."
        if [ "$2" = 1 ]; then
            echo "  The nginx that is running has no unmask module loaded: it runs WITHOUT unmask, as it did before."
        else
            echo "  The nginx that is running keeps the module and the configuration it has loaded."
        fi
    else
        echo "  The module is out, but 'unmask render-nginx' could not run: unmask's include files are as they were,"
        echo "  and the new build's nginx -t may fail on them.  Run"
        echo "    unmask render-nginx"
        echo "  to see why."
    fi
}

# http_links_out: take the packages' links out of every http include
# directory -- as links only; a file of one of those names is the operator's.
http_links_out() {
    for _ho_d in $HTTP_LINK_DIRS; do
        for _ho_n in $HTTP_LINK_NAMES; do
            [ -L "$_ho_d/$_ho_n" ] && rm -f "$_ho_d/$_ho_n" 2>/dev/null
        done
    done
    return 0
}

# http_inc_dir: the directory nginx includes inside http { }, for the links.
http_inc_dir() {
    if [ "$SELFBUILT_NGINX" = 1 ]; then
        echo "$OWN_HTTP_DIR"
    elif [ -d /etc/nginx/http.d ] && [ -r /etc/nginx/nginx.conf ] && awk '
        /^[[:space:]]*http[[:space:]]*\{/ { in_http=1 }
        in_http && /include[[:space:]]+\/etc\/nginx\/http\.d\// { found=1 }
        /^\}/ { in_http=0 }
        END { exit !found }' /etc/nginx/nginx.conf; then
        echo /etc/nginx/http.d
    else
        echo /etc/nginx/conf.d
    fi
}

# http_inc_link <dir>: put the link that loads http.inc there, where there is
# none, and point one of an earlier version at the file it is now.
http_inc_link() {
    _hi_src=/var/lib/unmask/nginx/http.inc
    _hi_link=$1/00-unmask.conf
    if [ ! -e "$_hi_link" ] || { [ -L "$_hi_link" ] && [ "$(readlink "$_hi_link")" != "$_hi_src" ]; }; then
        ln -sf "$_hi_src" "$_hi_link" && echo "  http.inc auto-load symlinked: $_hi_link -> $_hi_src"
    fi
}

# web_links_in <dir>: put unmask-web-nginx's two links back into the http
# include directory, where that package is installed and a link is gone: an
# nginx that was refused (refuse_nginx) and has been built again since, or
# one that arrived after the packages and reads another directory than the
# one they wired.  Made as the package's own postinstall makes them, and
# only where nothing is: never over a file, never over a link.
web_links_in() {
    [ -e "$WEB_PACKAGE_SIGN" ] || return 0
    for _wl in "00-unmask-upstream.conf:upstream.conf" "zz-unmask-fa-lbtrust.conf:forward-auth-lbtrust.conf"; do
        _wl_link=$1/${_wl%%:*}
        _wl_src=/var/lib/unmask/nginx/${_wl#*:}
        [ -e "$_wl_src" ] || continue
        if [ ! -e "$_wl_link" ] && [ ! -L "$_wl_link" ]; then
            ln -s "$_wl_src" "$_wl_link" 2>/dev/null && echo "  linked: $_wl_link -> $_wl_src"
        fi
    done
    return 0
}

# nginx_missing_report: what the operator reads when the nginx cannot read
# unmask's configuration (nginx_missing).  To stderr, like the report for a
# version with no module.
nginx_missing_report() {
    {
        echo "================================================================"
        echo "unmask-plugin-nginx: this nginx cannot read unmask's configuration -- nothing placed"
        echo "================================================================"
        echo "It was built without --with-http_realip_module.  unmask's include files"
        echo "read \$realip_remote_addr, a variable nginx has only with that module"
        echo "(every distribution's build has it, a plain ./configure does not): with"
        echo "them included, this nginx would not load its configuration."
        echo ""
        echo "Add --with-http_realip_module to its configure line, beside --with-compat,"
        echo "and build it again -- with a hosting panel, in the custom parameters of"
        echo "its nginx build.  The module is placed for the new build when nginx's"
        echo "service starts it; started some other way, run:"
        echo "    sh $PLUGIN_BASE/place-module.sh"
        echo "Until then nothing of unmask is where this nginx reads it: it starts"
        echo "WITHOUT unmask and no request is challenged; \`unmask doctor\` and the"
        echo "admin's notification list say so."
        echo "================================================================"
    } >&2
}

# refuse_nginx [quiet]: an nginx that cannot read unmask's configuration at
# all.  Nothing of unmask stays where it reads: the module and its loader,
# the packages' links in the http include directory, and the directives of
# the files a server block includes (the inert render).  The operator's own
# include lines can stay -- there is nothing behind them.  "quiet" leaves the
# report out, and the word on an nginx from before that build which is still
# running: the web package's check, in a run that has printed them already.
refuse_nginx() {
    [ "${1:-}" = quiet ] || nginx_missing_report
    _pm_strip_module
    http_links_out
    _rn_why="this nginx was built without --with-http_realip_module, which unmask's configuration needs (it reads \$realip_remote_addr)"
    _pm_marker "$_rn_why" inert
    rm -f "$INCLUDES_NOTE" 2>/dev/null
    _pm_render || _pm_empty_files "$_rn_why" inert ||
        echo "  ('unmask render-nginx' could not run: server.inc and protect.inc are as they were; run it once it can.)" >&2
    [ "${1:-}" = quiet ] || module_out_say
}

# >>> unwire >>>
# Taking the module out of nginx again: the load_module wiring and the .so.
#
# The lines between the two markers are the same, byte for byte, in
# place-module.sh (the fail-safe, which strips the module so that nginx still
# starts) and in preremove-plugin-nginx.sh (the package's removal);
# uninstall_test.sh fails when they differ.  A copy in each rather than a call
# from one to the other: the single-nginx variant of the plugin shares the
# preremove and ships no place-module.sh, and the fail-safe runs before every
# nginx start, where it must not depend on a second file being there.
#
# The two used to carry a list of directories each, and the lists disagreed.
# The directory is not theirs to list: nginx.conf decides it (an include of
# /etc/nginx/modules/*.conf, or of a directory of the operator's own, names
# one that was on neither), and a 50-mod-unmask.conf left behind names a .so
# that is gone -- nginx then dies on dlopen() at its next start.  So removal
# goes by where the conf was PUT, and looks in all of:
#   - the path the placer noted when it put the conf there ($WIRED_STATE);
#   - the directory nginx.conf names now, found the way the placer finds it
#     (main_include_dir);
#   - the directories the distributions use ($LOAD_CONF_DIRS): an install from
#     before the note, whose nginx.conf has changed since -- and unmask's own
#     one, which a self-built nginx includes (see nginx-layout above).
WIRED_STATE=/var/lib/unmask/plugin/.wired
LOAD_CONF=50-mod-unmask.conf
LOAD_CONF_DIRS="/etc/nginx/modules-enabled /etc/nginx/modules.d /etc/nginx/modules-available /etc/nginx/modules /usr/share/nginx/modules $OWN_MAIN_DIR"
# The comment the placer puts on a load_module line it adds to nginx.conf
# itself (a host with no include directory): what tells that line from one
# the operator wrote.
LOAD_TAG="# unmask-plugin-nginx: auto-added"
# A line that loads the module, for grep and sed both.  What is behind a # is
# not one: a load_module that was commented out -- the operator's line from
# before the package, one that was switched off -- and a remark that names the
# module load nothing.  Counted as one, it had the placer write no line of its
# own; nginx then refused http.inc, whose directives nothing had loaded, and
# the fail-safe took the protection off a host with nothing wrong with it.
LOAD_LIVE='^[^#]*load_module[[:space:]][^#]*ngx_http_unmask_module'

# main_include_dir: the directory of the first absolute-path include ahead of
# every block in nginx.conf -- where the distribution's nginx.conf loads its
# modules from (modules-enabled/, /usr/share/nginx/modules/, modules/).
# Nothing when nginx.conf has no such include; the line then goes into
# nginx.conf itself, at the top.
#
# Ahead of every block: nginx takes a load_module until it has read the
# first one, events { } as a rule.  After it -- or after a stream or mail
# block, whichever comes first -- it is "specified too late", and inside one
# "not allowed here".  So an include further down (a tcp.d/ between events and
# http, a stream block's own) is no place for the line.  With the conf put
# there, nginx refused a configuration that had nothing wrong with it, and the
# fail-safe took the module out: the site ran unprotected.
#
# Spelled for every awk the packages meet.  busybox's (Alpine) takes a bare
# "{" in a regex for an interval and ends a regex at a "/" inside brackets:
# through 0.1.55 it stopped on this program ("bad regex"), no directory was
# found on Alpine, and the line went into nginx.conf instead -- on the one
# distribution whose nginx.conf includes /etc/nginx/modules/*.conf.
main_include_dir() {
    [ -r "$NGINX_CONF" ] || return 0
    awk '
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
    ' "$NGINX_CONF" | sed 's|/\*\.conf;$||; s|;$||' | head -1
}

# conf_rewrite <file> <new>: make <file>'s content that of <new>, a scratch
# file the caller has written in full (and which is removed either way).
#
# The new content is put beside the file and renamed into place, so that
# nginx.conf is never half-written.  "The file" is the one a symlink names,
# not the link: nginx.conf is a symlink where a configuration manager or a
# panel keeps the real file elsewhere, and a rename onto the link turned it
# into a regular file while the file it named kept the old content.  And a
# copy of the file is made first (cp -p) and then filled, so the result has
# the file's own mode and owner: a temporary file made from nothing was
# root's and 0644, whatever nginx.conf had been.  An empty <new> is refused:
# no edit here empties nginx.conf.  On a failure the file is as it was.
conf_rewrite() {
    _cw_f=$(readlink -f "$1" 2>/dev/null) || _cw_f=
    [ -n "$_cw_f" ] && [ -f "$_cw_f" ] || _cw_f=$1
    _cw_t="$_cw_f.unmask-edit.$$"
    if [ -s "$2" ] && cp -p "$_cw_f" "$_cw_t" 2>/dev/null && cat "$2" > "$_cw_t" 2>/dev/null &&
       mv -f "$_cw_t" "$_cw_f" 2>/dev/null; then
        rm -f "$2" 2>/dev/null
        return 0
    fi
    rm -f "$_cw_t" "$2" 2>/dev/null
    return 1
}

# conf_mask <file> <re>: make a comment of the load_module on every line of
# <file> that matches <re>, by one byte: "#" for its "l".  For a file that
# cannot be written anew: on a full disk there is no room for the new one, and a
# byte that is there already needs none.  With the line left as it was, nginx
# stops at a module that is gone.  1 when there is no such line, or still one.
conf_mask() {
    _cm_all=$(grep -n "$2" "$1" 2>/dev/null | sed 's/:.*//')
    [ -n "$_cm_all" ] || return 1
    for _cm_n in $_cm_all; do
        _cm_l=$(sed -n "${_cm_n}p" "$1")
        _cm_at=$(head -n "$((_cm_n - 1))" "$1" | wc -c)
        _cm_in=$(printf '%s' "${_cm_l%%load_module*}" | wc -c)
        printf '#' | dd of="$1" bs=1 seek="$((_cm_at + _cm_in))" conv=notrunc 2>/dev/null || return 1
    done
    ! grep -q "$2" "$1" 2>/dev/null
}

# _uw_rm <path>: remove one file the package put there and, on a removal, say so.
_uw_rm() {
    [ -f "$1" ] || [ -L "$1" ] || return 0
    if rm -f "$1" 2>/dev/null; then
        UNWIRE_REMOVED=1
        [ "$_uw_mode" = remove ] && echo "unmask-plugin-nginx: removed $1"
    elif [ "$_uw_mode" = remove ]; then
        echo "unmask-plugin-nginx: WARNING -- could not remove $1 -- remove it by hand." >&2
    fi
    return 0
}

# unwire_module <strip|remove>: take the load_module wiring and the .so away.
#
#   strip   the fail-safe.  Says nothing (its caller does).  A load_module
#           line in nginx.conf goes whoever wrote it, as it always has: this
#           runs with nobody at the console, ahead of an nginx start that the
#           line would stop.  One that is commented out stops nothing, and
#           stays.  A line in a conf of the operator's, in the directory the
#           package's own goes into, is commented out: the file may hold more
#           than that.  $UNWIRE_OFF names those ("file:line", one a line).
#   remove  the package's removal.  Says what it removed.  Only what the
#           package put there goes: a load_module the operator wrote is
#           theirs, so it stays and is handed back in $UNWIRE_FOREIGN
#           ("file:line:text" lines) for the caller to name -- this time the
#           operator is reading.
#
# $UNWIRE_REMOVED is 1 when anything was removed.
unwire_module() {
    _uw_mode=$1
    UNWIRE_FOREIGN=""
    UNWIRE_OFF=""
    UNWIRE_REMOVED=0

    # What the placer noted.  The note lives in the unmask user's tree, so it
    # is read as a hint and no more: a path is taken only when it ends in one
    # of the two names this package gives its files.
    if [ -r "$WIRED_STATE" ]; then
        while read -r _uw_k _uw_p; do
            case "$_uw_k:$_uw_p" in
                conf:/*/"$LOAD_CONF"|so:/*/"$SO_NAME") _uw_rm "$_uw_p" ;;
            esac
        done < "$WIRED_STATE"
    fi

    # The directory nginx.conf names now, then the known ones.
    _uw_dir=$(main_include_dir)
    [ -n "$_uw_dir" ] && _uw_rm "$_uw_dir/$LOAD_CONF"
    for _uw_d in $LOAD_CONF_DIRS; do
        _uw_rm "$_uw_d/$LOAD_CONF"
    done

    # The .so: nginx's modules path, the home it gets on a read-only /usr, and
    # the one beside unmask's own directories for a self-built nginx (whose
    # modules path is not written to, so nothing is looked for there).
    _uw_mp=""
    if [ "${SELFBUILT_NGINX:-0}" != 1 ] && command -v nginx >/dev/null 2>&1; then
        _uw_mp=$(nginx -V 2>&1 | tr ' ' '\n' | sed -n 's|^--modules-path=||p' | head -1)
    fi
    [ -n "$_uw_mp" ] && _uw_rm "$_uw_mp/$SO_NAME"
    _uw_rm "$FALLBACK_SO_DIR/$SO_NAME"
    _uw_rm "$OWN_SO_DIR/$SO_NAME"
    # And what a trial that was killed left there (adopt_bundled in
    # place-module.sh).
    for _uw_d in "$_uw_mp" "$FALLBACK_SO_DIR" "$OWN_SO_DIR"; do
        [ -z "$_uw_d" ] || rm -f "$_uw_d/.$SO_NAME.trial."* 2>/dev/null
    done

    # The line in nginx.conf itself (conf_rewrite: never half-written, its
    # mode and owner kept, a symlink left a symlink).  Not in a self-built
    # nginx's: no line there is this
    # package's (it loads the module through the include of $OWN_MAIN_DIR,
    # emptied above), and its file is not edited, by the fail-safe either -- a
    # load_module the operator wrote there is named below, on a removal.  A
    # removal goes by the tag alone: the line it is on is the package's, live
    # or commented out (conf_mask's way too).
    _uw_re=$LOAD_LIVE
    _uw_live=$LOAD_LIVE
    [ "$_uw_mode" = remove ] && _uw_re="[l#]oad_module.*ngx_http_unmask_module.*$LOAD_TAG" _uw_live="$LOAD_LIVE.*$LOAD_TAG"
    if [ "${SELFBUILT_NGINX:-0}" != 1 ] && [ -w "$NGINX_CONF" ] && grep -q "$_uw_re" "$NGINX_CONF" 2>/dev/null; then
        _uw_t="$NGINX_CONF.unmask-unwire.$$"
        if sed "/$_uw_re/d" "$NGINX_CONF" > "$_uw_t" 2>/dev/null && conf_rewrite "$NGINX_CONF" "$_uw_t"; then
            UNWIRE_REMOVED=1
            [ "$_uw_mode" = remove ] && echo "unmask-plugin-nginx: removed the load_module line from $NGINX_CONF"
        else
            rm -f "$_uw_t" 2>/dev/null
            if conf_mask "$NGINX_CONF" "$_uw_live"; then
                UNWIRE_REMOVED=1
                [ "$_uw_mode" = remove ] && echo "unmask-plugin-nginx: commented out the load_module line in $NGINX_CONF (the file could not be written anew)"
            fi
        fi
    fi

    # The operator's own conf beside the package's.  With the .so gone, nginx
    # stops at that line as it does at one in nginx.conf.  The module is wired
    # through the package's conf when it comes back.
    if [ "$_uw_mode" = strip ] && [ "${SELFBUILT_NGINX:-0}" != 1 ]; then
        for _uw_d in "$_uw_dir" $LOAD_CONF_DIRS; do
            [ -d "$_uw_d" ] || continue
            for _uw_f in "$_uw_d"/*.conf; do
                [ -f "$_uw_f" ] && grep -q "$LOAD_LIVE" "$_uw_f" 2>/dev/null || continue
                _uw_n=$(grep -n "$LOAD_LIVE" "$_uw_f" | sed "s|^\([0-9]*\):.*|$_uw_f:\1|")
                _uw_t="$_uw_f.unmask-unwire.$$"
                if { sed "/$LOAD_LIVE/s/^/# /" "$_uw_f" > "$_uw_t" 2>/dev/null && conf_rewrite "$_uw_f" "$_uw_t"; } ||
                   conf_mask "$_uw_f" "$LOAD_LIVE"; then
                    UNWIRE_REMOVED=1
                    UNWIRE_OFF="$UNWIRE_OFF$_uw_n
"
                else
                    rm -f "$_uw_t" 2>/dev/null
                fi
            done
        done
    fi

    # What is still there after that is not this package's: name it.
    if [ "$_uw_mode" = remove ]; then
        UNWIRE_FOREIGN=$(
            {
                [ -r "$NGINX_CONF" ] && grep -n "$LOAD_LIVE" "$NGINX_CONF" /dev/null
                for _uw_d in "$_uw_dir" $LOAD_CONF_DIRS; do
                    [ -d "$_uw_d" ] || continue
                    for _uw_f in "$_uw_d"/*.conf; do
                        [ -f "$_uw_f" ] && grep -n "$LOAD_LIVE" "$_uw_f" /dev/null
                    done
                done
            } 2>/dev/null | sort -u
        )
    fi

    rm -f "$WIRED_STATE" 2>/dev/null
    if [ "$_uw_mode" = remove ]; then
        rmdir "$FALLBACK_SO_DIR" "$OWN_SO_DIR" "$OWN_MAIN_DIR" 2>/dev/null
        rmdir "$OWN_NGINX_DIR" 2>/dev/null     # unless unmask-web-nginx still has its own in it
    fi
    return 0
}
# <<< unwire <<<

# conf_drop <file> <line>: a conf of this package's that holds that one line,
# written whole or not at all -- nginx reads the directory at any time -- and
# left alone where it says so already.  This runs before every start of nginx:
# written over in place each time, the conf was left empty once the disk had no
# room for it, and nginx did not start without the module it loads.
conf_drop() {
    [ "$(cat "$1" 2>/dev/null)" = "$2" ] && return 0
    _cd_t="$1.new.$$"
    if { echo "$2" > "$_cd_t"; } 2>/dev/null && [ "$(cat "$_cd_t" 2>/dev/null)" = "$2" ] &&
       chmod 0644 "$_cd_t" 2>/dev/null && mv -f "$_cd_t" "$1" 2>/dev/null; then
        # SELinux: a file made by this script can land in the include dir with
        # the wrong type; relabel it so that nginx (httpd_t) can read it.
        command -v restorecon >/dev/null 2>&1 && restorecon -F "$1" 2>/dev/null
        return 0
    fi
    rm -f "$_cd_t" 2>/dev/null
    return 1
}

# wired_record <so path> [<conf path>]: note where the module and the conf
# that loads it were put, so that unwire_module looks there first, whatever
# nginx.conf says by then.  Rewritten only when it changed: this runs before
# every nginx start.  The directory is in the unmask user's tree, so the note
# is made under a fresh name and renamed into place -- a link planted at
# either name is replaced, never written through.
wired_record() {
    _wr_new="so $1"
    [ -n "${2:-}" ] && _wr_new="$_wr_new
conf $2"
    [ "$(cat "$WIRED_STATE" 2>/dev/null)" = "$_wr_new" ] && return 0
    mkdir -p "${WIRED_STATE%/*}" 2>/dev/null || return 0
    _wr_tmp="$WIRED_STATE.tmp.$$"
    rm -f "$_wr_tmp" 2>/dev/null
    if ( set -C; printf '%s\n' "$_wr_new" > "$_wr_tmp" ) 2>/dev/null; then
        mv -f "$_wr_tmp" "$WIRED_STATE" 2>/dev/null || rm -f "$_wr_tmp" 2>/dev/null
    fi
    return 0
}

# unmask_error <nginx -t output>: 0 when the failure is about OUR OWN wiring
# artifacts: the module itself (ngx_http_unmask...), our autoload/symlink confs
# (00-unmask*, 50-mod-unmask) and the render output (/var/lib/unmask/nginx/).
# A bare "unmask" match is too broad: an OPERATOR conf that includes the
# forward-auth snippet (/etc/unmask/forward-auth/server.inc, which web-nginx
# shipped until 0.1.62) mentions an unmask path too -- and when that file is
# absent (mid-transaction on a reinstall, or for good since 0.1.63 stopped
# shipping it), the broad match stripped a perfectly healthy native module.  Stripping can never fix those errors anyway
# (we don't touch operator vhosts), so leave them to the operator / the rest of
# the transaction.
# A variable nginx does not know it names without the file it is read in: one of
# the module's own is unmask's.  One error is unmask's doing without naming it
# at all: _pm_map_hash_ours.
unmask_error() {
    _PM_MAP_HASH=""
    printf '%s\n' "$1" | grep -qiE 'ngx_http_unmask|00-unmask|50-mod-unmask|/var/lib/unmask/nginx/|unknown "(unmask_|client_ja4)[a-z0-9_]*" variable' || _pm_map_hash_ours "$1"
}

# _pm_map_hash_ours <nginx -t output>: 0 when nginx refuses a map_hash
# directive of the host's because of unmask's maps; _PM_MAP_HASH says so to
# disable_unmask_module.
#
# nginx settles the size of its map hash at the first map it reads, and takes
# map_hash_bucket_size and map_hash_max_size once, ahead of that.  http.inc
# opens maps; so in a file nginx reads after it, conf.d/tuning.conf, such a
# line is a "duplicate".  The message names that file and nothing of unmask's,
# and nginx does not start, or load anything, until the line is moved.  Two
# such lines of the host's own bring the same message, and those are none of
# unmask's business.  So nginx is asked again with unmask's files emptied.
#
# They are put back as they were, whatever it says: the caller does what there
# is to do.  They stay on the disk meanwhile, under another name, and the
# marker goes ahead of the empty ones: a run that is cut short leaves the
# fail-safe behind, which the next one ends, and not an nginx that loads files
# without a word in them.
MAP_HASH_TWICE='"map_hash_(bucket|max)_size" directive is duplicate'
_PM_MAP_HASH=""
_pm_map_hash_ours() {
    printf '%s\n' "$1" | grep -E "$MAP_HASH_TWICE" >/dev/null || return 1
    _mh_dir=$(dirname "$FAILSAFE_MARKER")
    _mh_mark=${FAILSAFE_MARKER##*/}
    rm -f "$_mh_dir"/.asked.* 2>/dev/null       # of a run that was cut short
    _mh_was=$(mktemp "$_mh_dir/.asked.XXXXXX" 2>/dev/null) || return 1
    _mh_all=1
    for _mh_f in "$_mh_mark" http.inc server.inc protect.inc; do
        [ ! -e "$_mh_dir/$_mh_f" ] || ln "$_mh_dir/$_mh_f" "$_mh_was.$_mh_f" 2>/dev/null ||
            cp -p "$_mh_dir/$_mh_f" "$_mh_was.$_mh_f" 2>/dev/null || _mh_all=""
    done
    if [ -n "$_mh_all" ]; then
        _pm_marker "$(unmask_error_line "$1")" refused
        if _pm_empty_files "" refused; then
            _pm_nginx_t | grep -E "$MAP_HASH_TWICE" >/dev/null || _PM_MAP_HASH=1
        fi
        for _mh_f in http.inc server.inc protect.inc "$_mh_mark"; do
            if [ -e "$_mh_was.$_mh_f" ]; then
                mv -f "$_mh_was.$_mh_f" "$_mh_dir/$_mh_f" 2>/dev/null
            else
                rm -f "$_mh_dir/$_mh_f" 2>/dev/null
            fi
        done
    fi
    rm -f "$_mh_was" "$_mh_was".* 2>/dev/null
    [ -n "$_PM_MAP_HASH" ]
}
# What the operator does about it.
_pm_map_hash_say() {
    echo "  nginx takes map_hash_bucket_size and map_hash_max_size only ahead of the first map it reads, and unmask's"
    echo "  http.inc has maps.  To have unmask back, move that line to the top of http { } in $NGINX_CONF, then run"
    echo "    sh $PLUGIN_BASE/place-module.sh"
    echo "  and restart nginx.  'unmask doctor' names the line as well."
}
unmask_error_line() {
    printf '%s\n' "$1" | grep -iE 'ngx_http_unmask|00-unmask|50-mod-unmask|map_hash|/var/lib/unmask/nginx/' | head -1
}

# disable_unmask_module: take the module out so a stock nginx still starts.
# Used when no bundled .so matches the host nginx (= the host upgraded nginx to
# a version we don't ship a module for) and when `nginx -t` fails on unmask's
# wiring.  Leaving the old load_module + an ABI-incompatible .so in place makes
# nginx fail to start ENTIRELY -- the "host-nginx-upgrade orphan" outage.
# Coming up WITHOUT protection (degraded) beats a dead web server.
#
# The configuration is then re-rendered without the module (the marker written
# first is what tells `unmask render-nginx` to): http.inc stays included, because
# a vhost that includes server.inc -- the README's setup -- names http.inc's
# log_format and cannot start without it.  Before this re-render the fail-safe
# dropped http.inc instead, and such a host could not start nginx at all
# (`unknown log format "unmask_minimal"`).  Its link is made where there is
# none: the packages' first install on an nginx with no module, and a host
# where an update took it out.  Where unmask cannot render -- no binary, a
# config it cannot read, a full disk -- the files are emptied from here
# instead (_pm_empty_files).
# The bundled .so files stay under $PLUGIN_BASE for a later re-pick.
#
# One step further down, where http.inc itself is not read: an nginx built
# from source whose nginx.conf does not include unmask's http directory (the
# operator has not added the line, or a panel wrote the file anew), and any
# nginx on which `nginx -t` still fails on unmask's files with the module
# out.  unmask's files are then rendered with nothing in them that nginx could
# refuse (the marker's `inert:` line asks the render for that): a server block
# that includes them loads, and the sites serve as they would without unmask.
# An error over the host's map hash (_pm_map_hash_ours) goes there at once: the
# files without the module have the same maps.
#
# _pm_empty_files <reason> [inert]: put files with nothing in them in the place
# of the three that nginx reads, where the render cannot run.  What is on disk
# is for the module then: http.inc carries its directives, and server.inc,
# which the operator's server blocks include, names what http.inc defines --
# so that taking http.inc alone out of nginx, as was done here, left an nginx
# that did not start either.  The link to http.inc stays: the next render that
# works brings the configuration without the module, with the admin UI in it.
# On a full disk the marker may be there without a word; the files leave room
# for its text as they go, and it is written again.
_pm_empty_files() {
    _ef_rc=0
    for _ef_f in http.inc server.inc protect.inc; do
        _pm_put "$(dirname "$FAILSAFE_MARKER")/$_ef_f" \
            "# unmask: emptied by the plugin's fail-safe -- 'unmask render-nginx' could not run; see 'unmask doctor'" || _ef_rc=1
    done
    [ -s "$FAILSAFE_MARKER" ] || _pm_marker "$@"
    return "$_ef_rc"
}
disable_unmask_module() {
    _pm_strip_module
    if [ -n "${UNWIRE_OFF:-}" ]; then
        echo "  switched off, with a # in front: the load_module line in a file of yours.  It names the module that is taken"
        echo "  out here, and nginx would not start with it.  Once the module is back, this package's own conf loads it."
        printf '%s' "$UNWIRE_OFF" | sed 's/^/       /'
    fi
    _dm_inert=${_PM_MAP_HASH:+refused}
    _pm_http_included || _dm_inert=inert
    _pm_marker "${1:-}" "$_dm_inert"
    if _pm_render; then
        echo "  fail-safe: stripped the unmask module (load_module + .so) and re-rendered the configuration WITHOUT it:"
        if [ "$_dm_inert" = refused ]; then
            echo "             unmask's files hold no map now, so nginx takes the host's line: it starts and the sites serve"
            echo "             as without unmask, protection is OFF."
        elif [ -n "$_dm_inert" ]; then
            echo "             this nginx does not include unmask's http directory, so the files its server blocks include"
            echo "             carry nothing: nginx starts and the sites serve as without unmask, protection is OFF."
        else
            echo "             nginx starts and the admin UI stays reachable, protection is OFF until the module is back."
        fi
    elif _pm_empty_files "${1:-}" "$_dm_inert"; then
        echo "  fail-safe: stripped the unmask module (load_module + .so).  'unmask render-nginx' could not run, so the files of"
        echo "             unmask's that nginx reads are emptied: nginx starts and the sites serve as without unmask, protection"
        echo "             is OFF.  Once it can run (its error says what is in the way):   sh $PLUGIN_BASE/place-module.sh"
    else
        # Not even that: http.inc is taken out of nginx, which only removes.
        for f in $HTTP_INC_LINKS; do rm -f "$f" 2>/dev/null; done
        _dm_inert=inert
        _pm_marker "${1:-}" inert
        echo "  fail-safe: stripped unmask nginx wiring (load_module + http.inc + .so) so nginx still starts without the module."
        echo "             'unmask render-nginx' could not run; once it can:   sh $PLUGIN_BASE/place-module.sh"
    fi
    [ "$_dm_inert" = inert ] || _pm_http_link
    if err=$(_pm_nginx_t); then
        echo "  nginx -t passes without the module.  'unmask doctor' names the cause; the marker $FAILSAFE_MARKER"
        echo "  clears, and the full configuration is rendered again, once nginx -t passes with the module wired."
    elif [ -z "$_dm_inert" ] && unmask_error "$err"; then
        # Still one of unmask's files, with the module out: what a server
        # block includes names something http.inc defines, and nginx reads
        # http.inc after the sites; or unmask's maps are in the way of a line
        # of the host's.  Nothing is left to take out but the directives
        # themselves.
        echo "  nginx -t still fails on unmask's files without the module:"
        printf '%s\n' "$err" | sed 's/^/       /'
        _dm_hash=$_PM_MAP_HASH
        _pm_marker "${1:-}" refused
        if { _pm_render || _pm_empty_files "${1:-}" refused; } && err=$(_pm_nginx_t); then
            echo "  so they are now rendered with nothing in them that nginx could refuse: nginx -t passes, nginx starts and"
            echo "  the sites serve as without unmask.  'unmask doctor' names the cause."
            [ -z "$_dm_hash" ] || _pm_map_hash_say
        else
            echo "  and it fails with those rendered empty as well:"
            printf '%s\n' "$err" | sed 's/^/       /'
        fi
    else
        echo "  nginx -t still fails without the module:"
        printf '%s\n' "$err" | sed 's/^/       /'
    fi
    module_out_say
}

# module_out_say: the last word on a module that is out of what is on disk.
# An nginx that is running has read nothing of it: it goes on with the module
# and the configuration it has loaded, and what ends the protection is its
# next reload or restart.  Neither package asks for one while the module is
# out; this says why not to do it for any other reason.
#
# Where the module was out before this run, somebody may have reloaded nginx
# since, and on musl the memory map does not show it (nginx_has_module).
#
# One case is the other way round: an nginx that the module kills.  A check by
# itself (--verify) has not looked at nginx's OpenSSL; the run that took the
# module out for it has, and its marker names the library.
module_out_say() {
    nginx_has_module || return 0
    [ -n "$OTHER_OPENSSL" ] ||
        OTHER_OPENSSL=$(sed -n "s/^reason: no module for this nginx's OpenSSL (\(.*\))\$/\1/p" "$FAILSAFE_MARKER" 2>/dev/null)
    if [ -n "$OTHER_OPENSSL" ] && nginx_dies_of_module "$OTHER_OPENSSL"; then
        RESTART_NOW=1
        echo "  !! The nginx that is running has the module loaded, and with it fails every HTTPS connection.  Restart it now:"
        _mo_restart=$(service_restart_cmd nginx)
        [ -z "$_mo_restart" ] || echo "       $_mo_restart"
        return 0
    fi
    if [ "$WAS_OUT" = 1 ] && nginx_has_module musl; then
        echo "  !! Unless nginx was reloaded or restarted since the module was taken out, it still has it loaded and"
        echo "     goes on protecting the sites."
    else
        echo "  !! The nginx that is running still has the module loaded and goes on protecting the sites."
    fi
    echo "     Do NOT reload or restart it before the cause is fixed and this has brought unmask back:"
    echo "       sh $PLUGIN_BASE/place-module.sh"
}

# _pm_full_again: the module is wired, so the full configuration takes the
# place of the one without it.  The marker goes first: it is what the render
# asks.  When the render cannot run and what is on disk is still without the
# module -- rendered so, or emptied -- the marker comes back, as the
# fail-safe's: nginx loads the module and those files without a word, and
# nothing else says that no request is challenged.
_pm_full_again() {
    _fa_inert=$(_pm_marker_inert_as)
    rm -f "$FAILSAFE_MARKER" 2>/dev/null
    _pm_render && return 0
    if ! grep '^[[:space:]]*unmask_bv_secret[[:space:]]' "$(dirname "$FAILSAFE_MARKER")/http.inc" >/dev/null 2>&1; then
        _pm_marker "the configuration could not be rendered again with the module back in place ('unmask render-nginx' says why); run: sh $PLUGIN_BASE/place-module.sh" "$_fa_inert"
        echo "  WARNING: 'unmask render-nginx' failed -- what is on disk is still without unmask.  Once it works, run"
        echo "    sh $PLUGIN_BASE/place-module.sh"
        STILL_WITHOUT=1
        module_out_say
    else
        echo "  WARNING: 'unmask render-nginx' failed -- run it by hand, then nginx -t."
    fi
}

# verify_or_disable: run `nginx -t` and, if it fails *because of unmask*, take
# the module out (disable_unmask_module) so nginx still starts.  A failure whose
# error does NOT reference unmask is a pre-existing host config error -- leave
# unmask alone and let the operator fix it (never mask their own bug).  This is
# the catch-all for a bad render: a missing community-bans map, a stale http.inc,
# an unknown directive -- anything that would otherwise leave nginx unable to
# start/reload after install.  Called at the end of the picker's own flow and,
# via `--verify`, by the web-nginx postinstall, so whichever wires last runs the
# final check.
#
# The way back: when the marker is there and nginx -t passes with a module in
# place, the marker goes and the full configuration is rendered -- which must
# load too, so it is checked once more, and stripped again if it does not (that
# strip renders the degraded configuration again, so this cannot loop).  With
# no module in place the degraded configuration is left as it is: nginx -t
# passing without a module says nothing about the module.
#
# An argument is why the module in place may not be the one for this nginx
# (place_none).  The marker then gives that, ahead of nginx's words.
VERIFY_FIRST=""
VERIFY_REFUSED=""
verify_or_disable() {
    command -v nginx >/dev/null 2>&1 || return 0
    if err=$(_pm_nginx_t); then
        if [ -e "$FAILSAFE_MARKER" ]; then
            if _pm_module_wired && _pm_scope_included; then
                echo "  fail-safe cleared: nginx -t passes with the module wired; rendering the full configuration again."
                _pm_full_again
                if ! err=$(_pm_nginx_t); then
                    if unmask_error "$err"; then
                        echo "  !! nginx -t fails on the full configuration -- taking the module out again (fail-safe):"
                        printf '%s\n' "$err" | sed 's/^/       /'
                        _vd_hash=$_PM_MAP_HASH
                        disable_unmask_module "$(unmask_error_line "$err")"
                        [ -z "$_vd_hash" ] || _pm_map_hash_say
                    else
                        echo "  nginx -t failed on the full configuration, but the error does NOT reference unmask (= host config error). Leaving unmask in place:"
                        printf '%s\n' "$err" | sed 's/^/       /'
                    fi
                fi
            elif _pm_module_wired; then
                # A self-built nginx: the module is in place and its nginx.conf
                # does not include both of unmask's directories.  The full
                # configuration cannot load there; the lines are named below.
                echo "  fail-safe still active ($FAILSAFE_MARKER): the module is in place, but $NGINX_CONF does not"
                echo "  include both of unmask's directories; the configuration stays rendered without unmask until it does"
                echo "  and nginx is started again."
            else
                echo "  fail-safe still active ($FAILSAFE_MARKER): no module in place for nginx to load; the configuration stays rendered without it."
                module_out_say
            fi
        fi
        return 0
    fi
    if unmask_error "$err"; then
        # (--verify, below: the whole run comes first, and then this again.)
        if [ -n "$VERIFY_FIRST" ]; then
            VERIFY_REFUSED=1
            return 0
        fi
        _vd_hash=$_PM_MAP_HASH
        if [ -n "$_vd_hash" ]; then
            echo "  !! nginx -t failed over a line that unmask's maps leave no room for -- disabling the module (fail-safe) so nginx still starts:"
        else
            echo "  !! nginx -t failed and the error references unmask -- disabling the module (fail-safe) so nginx still starts:"
        fi
        printf '%s\n' "$err" | sed 's/^/       /'
        disable_unmask_module "${1:+$1; the one from before does not load: }$(unmask_error_line "$err")"
        [ -z "$_vd_hash" ] || _pm_map_hash_say
    else
        echo "  nginx -t failed, but the error does NOT reference unmask (= pre-existing host config error). Leaving unmask in place:"
        printf '%s\n' "$err" | sed 's/^/       /'
        # It was out for a build only (build_watch), which may have failed on
        # this very error: back to what was there before it.
        if _pm_marker_building && _pm_module_wired && _pm_scope_included; then
            echo "  The module was out for a build of nginx: rendering the full configuration again."
            _pm_full_again
        fi
    fi
}

# place_none <reason>: this run places no module, for another reason than the
# version of nginx: the module cannot be written, or something it takes to
# pick or to load one is missing.  One from before may be in place -- for the
# nginx from before, as often as not: an upgrade of nginx is what this script
# runs for -- and an nginx that does not load it does not start.  So nginx -t
# decides, as it does after a placement: a module that loads stays, any other
# is taken out with the reason noted.  0 when one stays.
place_none() {
    if _pm_module_wired || _pm_stands_in main; then
        verify_or_disable "$1"
    else
        disable_unmask_module "$1"
    fi
    [ ! -e "$FAILSAFE_MARKER" ] || return 1
    echo "  The module from before stays in place."
}

# --nginx-building: the second watch saw a build of nginx come to its first
# object file (unmask-nginx-build.path).  Ahead of the lock, which it must
# not hold for as long as it runs.
if [ "${1:-}" = "--nginx-building" ]; then
    SELFBUILT_NGINX=1
    build_watch
    exit 0
fi

# --nginx-start: from the unit that comes before nginx's service.  The sites
# are down for as long as it takes, so a trial that failed is not made again
# with every start (adopt_bundled).
TRY_ONCE=""
[ "${1:-}" != "--nginx-start" ] || TRY_ONCE=1

# One run at a time (not when the unit test reads the functions).
[ -n "${PLACE_MODULE_TEST:-}" ] || _pm_lock
{       # to the end of the file, with the lock's descriptor closed

# --nginx-changed: the watch on a self-built nginx's binary saw the file
# change or go (unmask-nginx-binary.path).  Takes unmask out and nothing
# else; the ordinary run puts it back.  A change that leaves the build the
# module was placed for -- a touch, a chmod -- is none.
if [ "${1:-}" = "--nginx-changed" ]; then
    SELFBUILT_NGINX=1
    if nginx_bin_same; then
        exit 0
    fi
    _pm_out && exit 0      # out already
    if _nc_bin=$(nginx_bin_real); then
        _nc_why="the nginx binary changed ($_nc_bin is not the build the module was placed for)"
    else
        _nc_why="the nginx binary is gone (an nginx built from source is being replaced)"
    fi
    echo "unmask-plugin-nginx: $_nc_why."
    go_inert "$_nc_why"
    go_inert_say $?
    # A new build that cannot read unmask's http files at all (nginx_missing)
    # does not find them in its way either.
    if command -v nginx >/dev/null 2>&1 && [ -n "$(nginx_missing)" ]; then
        http_links_out
    fi
    exit 0
fi

if ! command -v nginx >/dev/null 2>&1; then
    # An nginx built from source that was wired and is gone -- a panel is
    # between two builds: the next one must load whatever it finds.
    if _pm_own_wiring; then
        SELFBUILT_NGINX=1
        echo "unmask-plugin-nginx: the nginx built from source that carried the module is gone."
        go_inert "nginx is not installed (an nginx built from source was removed)"
        go_inert_say $?
    fi
    # The packages install no nginx (rpm and deb name it as a suggestion):
    # the module goes into the one the host runs, whichever that is.
    cat <<EOF
unmask-plugin-nginx: no nginx command on this host, so no module was placed.
  unmask installs none -- the module goes into the nginx the host runs: the
  distribution's package, nginx.org's, or one built from source --with-compat
  (on root's PATH: link one that is not into /usr/local/sbin).
  Once it is there, place the module:
      sudo sh /usr/share/unmask/plugin/place-module.sh
  (where systemd starts nginx.service, that start places it.)
EOF
    exit 1
fi

# An nginx built without what unmask's configuration needs gets nothing of
# it, on every run: the package's, the one before nginx starts, the web
# package's check (nginx_missing, refuse_nginx).
if [ -n "$(nginx_missing)" ]; then
    if [ "${1:-}" = "--verify" ]; then
        refuse_nginx quiet
        exit 0
    fi
    refuse_nginx
    exit 1
fi

# _pm_left_without: 0 when what is on disk leaves nginx without unmask: the
# fail-safe's marker is there and no module is, or the module is back and the
# configuration could not be rendered with it (_pm_full_again).  (With the
# marker and a module otherwise, what is missing is a line in a self-built
# nginx's nginx.conf.)
STILL_WITHOUT=0
_pm_left_without() { [ -e "$FAILSAFE_MARKER" ] && { [ "$STILL_WITHOUT" = 1 ] || ! _pm_module_wired; }; }

# --verify: re-test the wiring in place, and take it out if *unmask* breaks
# `nginx -t`.  The web-nginx postinstall calls this after it (re)wires http.inc,
# so whichever package wires last runs the final check and a bad render never
# leaves nginx unable to start.
#
# The module is not picked again as long as the test passes.  In an upgrade the
# web package's script may run ahead of this package's: the configuration is
# the new version's then, and the module in place the one before it, which may
# not know a directive of it.  dpkg has unpacked the new bundle by that time.
# So a refusal that is unmask's is answered by a whole run, which places the
# module of the bundle and ends in the same check; it used to take the module
# out and say that the protection was off, for the plugin's own script to put
# it back a moment later.  (rpm has not: unmask-web-nginx suggests
# unmask-plugin-nginx, which rpm then runs first.)
if [ "${1:-}" = "--verify" ]; then
    VERIFY_FIRST=1
    verify_or_disable
    VERIFY_FIRST=""
    if [ -z "$VERIFY_REFUSED" ]; then
        _pm_left_without || exit 0
        [ "$RESTART_NOW" = 0 ] || exit 3
        exit 1
    fi
fi

# Detect musl libc (= Alpine / similar).  The bundled .so files are built
# against glibc; nginx on Alpine is linked against musl and cannot dlopen a
# glibc .so directly.  Alpine's `gcompat` package provides a glibc compat
# layer that lets dlopen + symbol resolution succeed.  If gcompat is present
# we proceed normally; otherwise we skip with a hint so apk add gcompat
# unblocks the operator.
if ldd --version 2>&1 | grep -qi musl \
   || [ -e /lib/ld-musl-x86_64.so.1 ] \
   || [ -e /lib/ld-musl-aarch64.so.1 ]; then
    if [ -e /lib/ld-linux-x86-64.so.2 ] || [ -e /lib/ld-linux-aarch64.so.1 ]; then
        echo "unmask-plugin-nginx: musl libc + gcompat detected (= Alpine with glibc compat). Proceeding with glibc-built module."
    else
        cat <<'EOF'
================================================================
unmask-plugin-nginx: musl libc without gcompat detected (= Alpine).
================================================================

The bundled module .so files are glibc-built.  Alpine's nginx is musl-
linked and cannot dlopen a glibc .so without the gcompat glibc compat
layer.  Install gcompat and rerun the unmask-plugin-nginx install:

  sudo apk add gcompat
  sudo apk add --no-cache unmask-plugin-nginx

(gcompat is listed as a soft `depends` in the apk metadata, so a plain
`apk add unmask-plugin-nginx` should already pull it in -- this branch
fires only when gcompat was explicitly excluded.)

Alternatively, run the gateway container in front of this server --
nginx with the module, and the daemon, in one image.  See
https://unmask.sh/install/#gateway

The .so binaries stay under /usr/share/unmask/plugin/ for inspection.
================================================================
EOF
        place_none "musl libc without gcompat, which the module needs to load"
        exit $?
    fi
fi

# ---- 0.5. Determine the host nginx's OpenSSL ABI ----
# Look at the version of libcrypto.so the nginx binary links against, and
# pick the plugin .so built against the matching ABI.  Thanks to the
# custom ClientHello parser (= ja4_parser.c), the same source is ABI-
# compatible across OpenSSL 0.9.7+, and we ship one .so per ABI built
# from the same source.
PLUGIN_DIR=""
# Also detect glibc version (= CentOS 6 = 2.12 / CentOS 7 = 2.17 / RHEL 8 = 2.28 etc.).
# Pick the CentOS 6 family glibc 2.12 build (= ships its own libcrypto.so.10)
# when glibc is older than 2.14.
GLIBC_VER=""
if command -v ldd >/dev/null 2>&1; then
    GLIBC_VER=$(ldd --version 2>/dev/null | head -1 | sed -n 's|.*[ ]\([0-9][0-9]*\.[0-9][0-9]*\)$|\1|p')
fi
glibc_lt_214() {
    # arg: e.g. "2.12" / "2.17".  Returns 0 (true) for < 2.14 (= 2.0 .. 2.13.999).
    case "$1" in
        2.[0-9]|2.[0-9].*|2.1[0-3]|2.1[0-3].*) return 0 ;;
        *) return 1 ;;
    esac
}

# resolve_libcrypto: print the libcrypto SONAME the host nginx uses, or "" if
# undetermined.  Order: (1) ldd of the nginx binary, (2) `nginx -V`'s "built
# with OpenSSL X" (nginx.org / self-built nginx links OpenSSL statically, so
# ldd is silent), (3) newest libcrypto SONAME present on the system.
# Pure-ish + test-injectable (= v0.1.1): tests override these hooks —
#   _rl_ldd_soname  : echoes the SONAME ldd would find ("" = none)
#   _rl_nginx_v     : echoes `nginx -V` output
#   _rl_have_so     : `_rl_have_so <soname>` returns 0 if that SONAME exists
# The default hooks below implement the real probes; place-module_test.sh
# redefines them to exercise ldd-silent / static-OpenSSL / LibreSSL cases.
_rl_ldd_soname() {
    command -v ldd >/dev/null 2>&1 || { echo ""; return; }
    ldd "$(command -v nginx)" 2>/dev/null | sed -n 's|.*\(libcrypto\.so\.[0-9.]*\).*|\1|p' | head -1
}
_rl_nginx_v() { nginx -V 2>&1; }
_rl_have_so() {
    for d in /lib64 /usr/lib64 /lib /usr/lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
        [ -e "$d/$1" ] && return 0
    done
    return 1
}

# install_so <src> <primary-dir> <fallback-dir>: atomically install the .so
# into primary-dir; when that fails (read-only /usr on an immutable distro),
# fall back to fallback-dir.  Prints the installed path on stdout, returns
# non-zero when neither landed.  tmp + rename(2) so a running nginx worker
# that still mmaps the old .so doesn't hit ETXTBSY mid-upgrade, and a SIGKILL
# during the copy can't leave a half-written .so on disk.
install_so() {
    _is_src=$1
    for _is_dir in "$2" "$3"; do
        [ -d "$_is_dir" ] || mkdir -p "$_is_dir" 2>/dev/null || continue
        _is_tmp="$_is_dir/$SO_NAME.tmp.$$"
        if cp -f "$_is_src" "$_is_tmp" 2>/dev/null \
           && chmod 0644 "$_is_tmp" 2>/dev/null \
           && mv -f "$_is_tmp" "$_is_dir/$SO_NAME" 2>/dev/null; then
            echo "$_is_dir/$SO_NAME"
            return 0
        fi
        rm -f "$_is_tmp" 2>/dev/null
    done
    return 1
}
# can_write <dir>: 0 when a file can be made in <dir>.  Asked by making one: a
# shell's `test -w` may say yes to root where the filesystem is mounted
# read-only.  A <dir> that is not there is made, open to all whatever umask
# this runs under: the nginx of a trial is not root's.
can_write() {
    [ -d "$1" ] || ( umask 022; mkdir -p "$1" ) 2>/dev/null || return 1
    rm -f "$1/.$SO_NAME.trial.$$" 2>/dev/null
    ( set -C; : > "$1/.$SO_NAME.trial.$$" ) 2>/dev/null || return 1
    rm -f "$1/.$SO_NAME.trial.$$" 2>/dev/null
}
# so_in_place <src> <primary-dir> <fallback-dir>: when the module already
# sitting at either location has exactly these bytes, print that path and
# return 0; install_so is then skipped.  The fallback counts only where the
# primary cannot be written: it lies in a directory the daemon's user can
# change, and nginx loads the module as root.
#
# install_so's rename is atomic, but it still gives the path a new inode, and
# nginx loads a module only at startup -- so replacing even an identical file
# left the host needing an nginx restart before it was back in a known state.
# Most upgrades do not change the module at all (it is rebuilt far less often
# than the admin), and those should not touch nginx.
so_in_place() {
    for _sp_dir in "$2" "$3"; do
        [ -f "$_sp_dir/$SO_NAME" ] && same_bytes "$1" "$_sp_dir/$SO_NAME" || continue
        [ "$_sp_dir" = "$2" ] || ! can_write "$2" || continue
        echo "$_sp_dir/$SO_NAME"
        return 0
    done
    return 1
}
# _rl_static_pick <own> <other ...>: the SONAME for an nginx that has OpenSSL
# 1.1, 3 or 4 linked in statically (a self-built nginx, a hosting panel's).
#
# The module then calls the OpenSSL inside the nginx binary -- nginx exports
# it, and the loader looks there first -- whichever of the three families the
# module was built in: the functions it uses are the same in all.  What the
# family does decide is the libcrypto the module FILE names, and the loader
# has to find that one on this system or the module is not loaded at all.
# Going by nginx's own OpenSSL alone picked the 1.1 module for an nginx built
# with a static 1.1.1 on a system that only has libcrypto.so.3 (most current
# distributions), and that module could not be opened.  So: nginx's own family
# when its libcrypto is on the system, the first of the others that is there
# when it is not, and nginx's own again when none is, for the error to name
# it.  OpenSSL 1.0 is not part of this: its ex-data classes are numbered
# differently, and a module of another family would file its per-connection
# data under the wrong one.
_rl_static_pick() {
    for _sp_so in "$@"; do
        _rl_have_so "$_sp_so" && { echo "$_sp_so"; return; }
    done
    echo "$1"
}
resolve_libcrypto() {
    local so ver
    so=$(_rl_ldd_soname)
    if [ -n "$so" ]; then echo "$so"; return; fi
    # ldd silent: parse `nginx -V`'s OpenSSL version.
    ver=$(_rl_nginx_v | sed -n 's|.*[Oo]pen[Ss][Ss][Ll] \([0-9][0-9.]*\).*|\1|p' | head -1)
    case "$ver" in
        4.*)   _rl_static_pick libcrypto.so.4 libcrypto.so.3 libcrypto.so.1.1; return ;;
        3.*)   _rl_static_pick libcrypto.so.3 libcrypto.so.4 libcrypto.so.1.1; return ;;
        1.1.*) _rl_static_pick libcrypto.so.1.1 libcrypto.so.3 libcrypto.so.4; return ;;
        1.0.*) echo "libcrypto.so.10";  return ;;
    esac
    # Still unknown (LibreSSL/BoringSSL/no version): the system's.  Where it
    # has several, 3 before 4: that family has a module for every version.
    for cand in libcrypto.so.3 libcrypto.so.4 libcrypto.so.1.1 libcrypto.so.10; do
        _rl_have_so "$cand" && { echo "$cand"; return; }
    done
    echo ""
}

# branch_newest <plugin-dir> <version>: the newest release of <version>'s
# branch (its major.minor) the bundle carries a module for; nothing when the
# bundle has none of that branch.
branch_newest() {
    _bn_branch=${2%.*}
    list_versions "$1" | while read -r _bn_v; do
        case "$_bn_v" in "$_bn_branch".*) echo "$_bn_v"; break ;; esac
    done
}

# pick_bundled <plugin-dir> <host-version>: print the path of the bundled .so
# built for exactly the host's nginx version, or return 1 when there is none.
#
# Exactly: nginx refuses a dynamic module built for any other version, a
# neighbouring patch release of the same branch included (ngx_module.c
# compares the module's nginx_version with its own and logs `module "..."
# version N instead of M`).  Through 0.1.53 this fell back to the closest
# patch of the same minor branch, calling it "assumes patch ABI
# compatibility": that module never loaded, the verify step's nginx -t failed
# on it, and the fail-safe stripped it -- the same end state as no module at
# all, reached after a misleading "closest match" line.  (A module built for
# an earlier patch release is placed since 0.1.65, but not as it is, and not
# on an assumption: adopt_bundled.)
pick_bundled() {
    _pb_so="$1/${SO_NAME%.so}-$2.so"
    [ -f "$_pb_so" ] || return 1
    echo "$_pb_so"
}

# ---- an nginx newer than this package ----
# nginx releases a patch when it has to -- a security fix, as often as not --
# and the distribution installs it the same night.  The module for it comes
# with the next unmask-plugin-nginx, and until then the sites were without
# unmask, although nearly every such release takes the module of the one
# before as it is: the version number, which nginx compares first, is the only
# thing that differs.  Nearly, and nginx does not say which: a patch release
# may move a member of the structures a module reads, and a module that reads
# the wrong one answers wrongly or takes nginx down.
#
# So it is tried.  `unmask try-module` writes this nginx's number into a copy
# of the newest module of the branch, starts this nginx with that copy -- as
# the daemon's user, on a configuration and in a directory of its own, on no
# port -- and asks for everything the module reads of a connection and of a
# request.  It takes a few seconds, once for an nginx and a module.

# adopt_bundled <so> <dir> <fallback-dir>: a module for the host's nginx out
# of <so>, which is built for an earlier patch release, when the two work
# together.  ADOPTED is the file to place: the one in place, when an earlier
# start of the same nginx put it there -- nothing is made then, and nothing
# run -- or else ADOPT_COPY, which is the caller's to remove.  That one is made
# where the module will be loaded from: a directory that lets nothing be
# loaded from it (noexec) is part of the answer.  On a failure ADOPT_SAID says
# what was wrong.
ADOPTED=""
ADOPT_COPY=""
ADOPT_SAID=""
adopt_bundled() {
    _ab_nginx=$(nginx_bin_real) || { ADOPT_SAID="no nginx binary found"; return 1; }
    # What a run that was killed left behind.  Not the copy of one that is at
    # it now, on a host where no lock keeps the two apart (no flock).
    for _ab_so in "$2/.$SO_NAME.trial."* "$3/.$SO_NAME.trial."*; do
        case "${_ab_so##*.}" in "$$"|*[!0-9]*) ;; *) kill -0 "${_ab_so##*.}" 2>/dev/null && continue ;; esac
        rm -f "$_ab_so" 2>/dev/null
    done
    for _ab_dir in "$2" "$3"; do
        [ -f "$_ab_dir/$SO_NAME" ] || continue
        [ "$_ab_dir" = "$2" ] || ! can_write "$2" || continue       # as in so_in_place
        if try_module -nginx "$_ab_nginx" -module "$1" -placed "$_ab_dir/$SO_NAME" -note "$TRIED_NOTE"; then
            printf '%s\n' "$TRIAL_OUT" | sed 's/^/  /'
            ADOPTED=$_ab_dir/$SO_NAME
            return 0
        fi
    done
    for _ab_dir in "$2" "$3"; do
        can_write "$_ab_dir" || continue
        ADOPT_COPY="$_ab_dir/.$SO_NAME.trial.$$"
        if try_module -nginx "$_ab_nginx" -module "$1" -out "$ADOPT_COPY" -note "$TRIED_NOTE" ${TRY_ONCE:+-once} && [ -s "$ADOPT_COPY" ]; then
            printf '%s\n' "$TRIAL_OUT" | sed 's/^/  /'
            ADOPTED=$ADOPT_COPY
            return 0
        fi
        rm -f "$ADOPT_COPY" 2>/dev/null
        ADOPT_COPY=""
        ADOPT_SAID=${TRIAL_SAID:-"the trial made no file"}
        return 1
    done
    ADOPT_SAID="neither $2 nor $3 can be written"
    return 1
}

# adopt_or_leave: the module of ADOPT_FROM for the host's nginx, or none and
# the end of this run.
adopt_or_leave() {
    echo "  no module for nginx ${HOST_VER} in this package, which is older; there is one for ${ADOPT_FROM}"
    # Until the trial is over the module in place is the one of the nginx
    # before, and this nginx does not start with it.
    trap adopt_stopped HUP INT TERM
    adopt_bundled "$SRC" "$MODULES_PATH" "$FALLBACK_SO_DIR"
    _al_rc=$?
    trap - HUP INT TERM
    if [ "$_al_rc" = 0 ]; then
        SRC=$ADOPTED
        trap 'rm -f "$ADOPT_COPY" 2>/dev/null' EXIT
        return 0
    fi
    case "$SELFBUILT_NGINX:$ADOPT_SAID" in
        1:*"not binary compatible"*) selfbuilt_refused_report "$ADOPT_SAID" ;;
        *) no_module_report "$PLUGIN_DIR" "$HOST_VER" "$ADOPT_FROM" "$ADOPT_SAID" ;;
    esac
    disable_unmask_module "nginx ${HOST_VER} is newer than this package, and the module built for ${ADOPT_FROM} could not be placed for it: $ADOPT_SAID"
    exit 1
}
# adopt_stopped: told to end in the middle of a trial (the unit's time limit, a
# shutdown).  The module of the nginx before does not stay behind.
adopt_stopped() {
    trap '' HUP INT TERM
    rm -f "$ADOPT_COPY" 2>/dev/null
    echo "unmask-plugin-nginx: stopped while the module for nginx ${ADOPT_FROM} was being tried with nginx ${HOST_VER}." >&2
    disable_unmask_module "nginx ${HOST_VER} is newer than this package, and the run that was trying the module built for ${ADOPT_FROM} with it was stopped"
    exit 1
}

# no_module_report <plugin-dir> <host-version> [<tried> <why not>]: what the
# operator can do when the bundle has no module for this nginx, and what came
# of the trial when one was made (adopt_bundled).  On stderr, like the other
# refusals; the fail-safe's own lines follow it.
no_module_report() {
    _nr_dir=$1; _nr_ver=$2; _nr_tried=${3:-}; _nr_why=${4:-}
    {
        echo "================================================================"
        echo "unmask-plugin-nginx: no module for nginx ${_nr_ver} -- nothing placed."
        echo "================================================================"
        echo "nginx loads a module built for exactly its own version, ${_nr_ver}, and"
        echo "refuses every other at start -- a neighbouring patch release of the"
        echo "same branch included (its error log then says \"version N instead of M\")."
        if [ -n "$_nr_tried" ]; then
            echo "For a patch release newer than this package the module of the one before,"
            echo "${_nr_tried}, is given its number, and placed once it passed a trial with this"
            echo "nginx.  It was not placed:"
            echo "    ${_nr_why}"
            echo "To have it tried again:"
            echo "    sh $PLUGIN_BASE/place-module.sh"
            [ ! -d "$SYSTEMD_RUN_DIR" ] || echo "(From a day later on, a start of nginx does so by itself.)"
        fi
        echo ""
        echo "This bundle carries a module for these nginx versions (${_nr_dir};"
        echo "\`ls /usr/share/unmask/plugin/*/\` lists every build shipped):"
        for v in $(list_versions "$_nr_dir"); do echo "  - $v"; done
        echo ""
        # The release of the same branch a host can move to: what someone on
        # an older patch release (a panel's build of last month, a hand build
        # nobody updated) is after first.  A host on a release newer than the
        # bundle is told so -- moving back would be the wrong advice.
        _nr_new=$(branch_newest "$_nr_dir" "$_nr_ver")
        if [ -n "$_nr_new" ]; then
            if [ "$(printf '%s\n%s\n' "$_nr_new" "$_nr_ver" | sort -V | tail -n 1)" = "$_nr_new" ]; then
                echo "The newest ${_nr_ver%.*} release here is ${_nr_new}.  Moving nginx to it is the"
                echo "shortest way out, and it carries the fixes nginx released after ${_nr_ver}."
            else
                echo "nginx ${_nr_ver} is newer than every ${_nr_ver%.*} release here (the newest is"
                echo "${_nr_new}): a later unmask-plugin-nginx carries it -- way 3 below."
            fi
            echo ""
        fi
        echo "Until a module is in place, nginx starts WITHOUT unmask (the fail-safe"
        echo "below sees to that) and no request is challenged; \`unmask doctor\`"
        echo "and the admin's notification list say so.  Ways out:"
        echo "  1) Move nginx to a bundled version and keep it there: install that"
        echo "     version and pin the nginx package (dnf versionlock / apt-mark hold /"
        echo "     apk add 'nginx=<version>') so the distribution's updates do not move"
        echo "     it off the list; then restart nginx.  A systemd host runs this script"
        echo "     before every nginx start; elsewhere run it by hand first:"
        echo "       sh /usr/share/unmask/plugin/place-module.sh"
        echo "  2) Build the module for nginx ${_nr_ver} from the unmask source on"
        echo "     another host (make build-module NGINX_VERSION=${_nr_ver}) and put it"
        echo "     into this bundle as ${_nr_dir}/${SO_NAME%.so}-${_nr_ver}.so:"
        echo "     the next run of this script places it like a bundled one."
        echo "  3) Install a later unmask-plugin-nginx that bundles ${_nr_ver}:"
        echo "     https://unmask.sh/install/ lists the versions each release ships."
        echo "  4) Run the gateway container in front of this server instead:"
        echo "     https://unmask.sh/install/#gateway"
        echo "================================================================"
    } >&2
}

# no_openssl_report <soname>: the same for an nginx that runs on an OpenSSL the
# bundle has no modules for.
no_openssl_report() {
    {
        echo "================================================================"
        echo "unmask-plugin-nginx: no module for this nginx's OpenSSL ($1)"
        echo "-- nothing placed."
        echo "================================================================"
        echo "The bundled modules are built for libcrypto.so.10, .so.1.1, .so.3 and"
        echo ".so.4.  One of them is not tried instead: where its library is installed"
        echo "too, this nginx loads it, and then fails every HTTPS connection."
        echo ""
        echo "Until a module is in place, nginx starts WITHOUT unmask (the fail-safe"
        echo "below sees to that) and no request is challenged; \`unmask doctor\`"
        echo "and the admin's notification list say so.  Ways out:"
        echo "  1) Run the gateway container in front of this server, with an nginx of"
        echo "     its own: https://unmask.sh/install/#gateway"
        echo "  2) Install a later unmask-plugin-nginx that has modules for it."
        echo "================================================================"
    } >&2
}

# _pm_dry_load <so>: whether THIS nginx takes THIS file -- `nginx -t` on a
# configuration of three lines that loads the module and nothing else, in a
# directory of its own.  Nothing of the operator's is read or written for it.
# Prints what nginx said; non-zero when nginx refuses.  For a self-built
# nginx, which has reasons to refuse that a distribution's does not: built
# without --with-compat, or with a module of its own that changes nginx's
# structures.  Where there is nowhere to ask -- no directory can be made, or a
# full disk has no room for the three lines, and nginx refuses an empty
# configuration -- it does not stand in the way (the check after the wiring
# still looks).
_pm_dry_load() {
    _dl_dir=$(mktemp -d 2>/dev/null) || return 0
    mkdir -p "$_dl_dir/logs" 2>/dev/null
    if ! printf 'load_module "%s";\npid %s/nginx.pid;\nevents {}\n' "$1" "$_dl_dir" 2>/dev/null > "$_dl_dir/nginx.conf"; then
        rm -rf "$_dl_dir"
        return 0
    fi
    _dl_out=$(nginx -t -p "$_dl_dir/" -c "$_dl_dir/nginx.conf" 2>&1)
    _dl_rc=$?
    rm -rf "$_dl_dir"
    printf '%s\n' "$_dl_out"
    return "$_dl_rc"
}

# selfbuilt_refused_report <nginx's words>: what the operator reads when a
# self-built nginx does not take the module.  To stderr, like the report for
# a version with no module.
selfbuilt_refused_report() {
    {
        echo "================================================================"
        echo "unmask-plugin-nginx: this nginx does not take the module -- nothing placed"
        echo "================================================================"
        echo "Asked to load the module on a configuration of its own, nginx said:"
        { printf '%s\n' "$1" | grep -E 'emerg|error' || printf '%s\n' "$1"; } | head -3 | sed 's/^/    /'
        echo ""
        case "$1" in
            *"not binary compatible"*)
                echo "An nginx built from source loads a packaged module only when it was"
                echo "configured --with-compat.  Add that option to its configure line and"
                echo "build it again -- with a hosting panel, in the custom parameters of"
                echo "its nginx build -- then run:"
                ;;
            *)
                echo "Once that is out of the way, run:"
                ;;
        esac
        echo "    sh $PLUGIN_BASE/place-module.sh"
        echo "Until then nginx starts WITHOUT unmask and no request is challenged;"
        echo "\`unmask doctor\` and the admin's notification list say so."
        echo "================================================================"
    } >&2
}

# Guard: when sourced by the unit test, stop here (no install side effects).
[ -n "${PLACE_MODULE_TEST:-}" ] && return 0 2>/dev/null

if command -v ldd >/dev/null 2>&1; then
    NGINX_BIN=$(command -v nginx)
    NGINX_LIBCRYPTO=$(_rl_ldd_soname)
    if [ -z "$NGINX_LIBCRYPTO" ]; then
        NGINX_LIBCRYPTO=$(resolve_libcrypto)
        # (An nginx with its OpenSSL built in: the module calls that one, and
        # is picked by the libcrypto its FILE names, which this system must
        # have -- see _rl_static_pick.  The line below then names the module's
        # family, not the OpenSSL inside nginx.)
        [ -n "$NGINX_LIBCRYPTO" ] && \
            echo "unmask-plugin-nginx: nginx -V/system probe -> $NGINX_LIBCRYPTO (ldd was silent: this nginx has its OpenSSL built in)"
    fi
    case "$NGINX_LIBCRYPTO" in
        libcrypto.so.4)
            PLUGIN_DIR="$PLUGIN_BASE/openssl4"
            echo "unmask-plugin-nginx: host OpenSSL = 4.x ($NGINX_LIBCRYPTO), glibc=$GLIBC_VER"
            ;;
        libcrypto.so.3)
            PLUGIN_DIR="$PLUGIN_BASE/openssl3"
            echo "unmask-plugin-nginx: host OpenSSL = 3.x ($NGINX_LIBCRYPTO), glibc=$GLIBC_VER"
            ;;
        libcrypto.so.1.1)
            PLUGIN_DIR="$PLUGIN_BASE/openssl11"
            echo "unmask-plugin-nginx: host OpenSSL = 1.1.x ($NGINX_LIBCRYPTO), glibc=$GLIBC_VER"
            ;;
        libcrypto.so.10|libcrypto.so.1.0)
            # Separate CentOS 6 (= glibc 2.12) and CentOS 7 (= glibc 2.17).
            if [ -n "$GLIBC_VER" ] && glibc_lt_214 "$GLIBC_VER"; then
                PLUGIN_DIR="$PLUGIN_BASE/glibc212"
                echo "unmask-plugin-nginx: host OpenSSL = 1.0.x ($NGINX_LIBCRYPTO) + glibc=$GLIBC_VER < 2.14 -> CentOS 6 build path"
            else
                PLUGIN_DIR="$PLUGIN_BASE/openssl10"
                echo "unmask-plugin-nginx: host OpenSSL = 1.0.x ($NGINX_LIBCRYPTO), glibc=$GLIBC_VER"
            fi
            ;;
        "")
            echo "WARNING: this nginx's OpenSSL cannot be told.  Trying the OpenSSL 3 path." >&2
            PLUGIN_DIR="$PLUGIN_BASE/openssl3"
            ;;
        *)
            # Not one the bundle has modules for: a LibreSSL, the OpenSSL
            # after 4.  The module for another one is no second best.  Where
            # the library it names is on the system as well -- an upgrade of
            # the distribution leaves it there -- it loads and `nginx -t`
            # passes.  But then two libraries that know nothing of each other
            # number what is kept with a connection: the module's entry takes
            # the place of nginx's own, and every worker dies at its first
            # HTTPS connection.  For the same reason the module from before
            # goes as well, whatever `nginx -t` says of it (place_none would
            # leave it).
            OTHER_OPENSSL=$NGINX_LIBCRYPTO
            no_openssl_report "$OTHER_OPENSSL"
            disable_unmask_module "no module for this nginx's OpenSSL ($OTHER_OPENSSL)"
            exit 1
            ;;
    esac
else
    echo "WARNING: ldd not found, skipping OpenSSL ABI detection.  Trying the OpenSSL 3 path." >&2
    PLUGIN_DIR="$PLUGIN_BASE/openssl3"
fi

[ -d "$PLUGIN_DIR" ] || {
    echo "ERROR: plugin dir $PLUGIN_DIR does not exist.  Please verify the package contents." >&2
    place_none "the package's modules for this nginx's OpenSSL are missing ($PLUGIN_DIR)"
    exit $?
}

# ---- 1. host nginx version ----
HOST_VER=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
if [ -z "$HOST_VER" ]; then
    echo "ERROR: failed to parse 'nginx -v'.  Skipping module placement." >&2
    place_none "'nginx -v' names no version"
    exit $?
fi
echo "unmask-plugin-nginx: host nginx ${HOST_VER}"

# ---- 2. the bundled .so for this nginx ----
# The one built for exactly its version; for a patch release that is newer
# than this package, the one before it, which has to pass a trial (below, once
# it is known where it goes).
ADOPT_FROM=""
if SRC=$(pick_bundled "$PLUGIN_DIR" "$HOST_VER"); then
    echo "  exact match: $(basename "$SRC")"
    rm -f "$TRIED_NOTE" 2>/dev/null
else
    ADOPT_FROM=$(adoptable "$PLUGIN_DIR" "$HOST_VER")
    if [ -z "$ADOPT_FROM" ]; then
        no_module_report "$PLUGIN_DIR" "$HOST_VER"
        # A re-run on a host nginx upgrade to an unbundled version leaves a now-
        # ABI-incompatible .so + load_module behind, which kills nginx on next
        # start.  Strip the wiring so nginx still comes up (degraded), not dead.
        disable_unmask_module "no bundled module for host nginx ${HOST_VER}"
        exit 1
    fi
    SRC=$(pick_bundled "$PLUGIN_DIR" "$ADOPT_FROM")
fi

# ---- 3. where the module file goes ----
# A distribution's nginx: its modules path, from `nginx -V`.  A self-built
# one: unmask's own directory beside the two that nginx includes -- nothing is
# written under its prefix, a modules path it may name included.
if [ "$SELFBUILT_NGINX" = 1 ]; then
    MODULES_PATH=$OWN_SO_DIR
    echo "unmask-plugin-nginx: an nginx built from source (configuration: $NGINX_CONF) -- its files are left as they are"
    # The watch on its binary and what its configuration includes (for
    # doctor), whatever this run goes on to find: a build the module is
    # refused by is watched too -- it is the one that will be built again.
    watch_unit_write
    includes_note
    # A fork that names an nginx version (Tengine does, and a panel offers it
    # beside nginx) is not that nginx: its structures differ, and a module
    # built for the version it names may load and then read the wrong fields.
    # Not placed there, whatever a load test would say.
    case "$(nginx -v 2>&1)" in
        *[Tt]engine*|*[Oo]pen[Rr]esty*)
            {
                echo "================================================================"
                echo "unmask-plugin-nginx: a fork of nginx, not nginx ${HOST_VER} -- nothing placed"
                echo "================================================================"
                nginx -v 2>&1 | sed 's/^/    /'
                echo "The bundled modules are built for nginx itself, version by version; a"
                echo "fork changes nginx's structures, and a module that loads into it can"
                echo "read the wrong fields.  Use nginx (one of the bundled versions), or the"
                echo "gateway container in front of this server: https://unmask.sh/install/"
                echo "================================================================"
            } >&2
            disable_unmask_module "a fork of nginx, not nginx ${HOST_VER}"
            exit 1
            ;;
    esac
    [ -z "$ADOPT_FROM" ] || adopt_or_leave
    # Does it take the module at all?  Asked before anything is placed, so
    # that the answer comes here and in words, not as a failed `nginx -t`
    # after the operator has added the include lines.
    if ! _pm_dry_err=$(_pm_dry_load "$SRC"); then
        selfbuilt_refused_report "$_pm_dry_err"
        # A module wired by an earlier run would stop this nginx from starting.
        disable_unmask_module "nginx ${HOST_VER} does not load the module: $(printf '%s\n' "$_pm_dry_err" | grep -m1 -E 'emerg|error')"
        exit 1
    fi
else
    MODULES_PATH=$(nginx -V 2>&1 | tr ' ' '\n' | sed -n 's|^--modules-path=||p' | head -1)
    if [ -z "$MODULES_PATH" ] && [ -n "$ADOPT_FROM" ]; then
        no_module_report "$PLUGIN_DIR" "$HOST_VER"
        disable_unmask_module "no bundled module for host nginx ${HOST_VER}"
        exit 1
    fi
    if [ -z "$MODULES_PATH" ]; then
        cat >&2 <<EOF
ERROR: nginx -V has no --modules-path, cannot place automatically.
  Place the chosen module by hand:
    cp $SRC /usr/lib/nginx/modules/$SO_NAME
EOF
        exit 1
    fi
    [ -z "$ADOPT_FROM" ] || adopt_or_leave
fi

# ---- 4. install (with an immutable-/usr fallback) ----
MODULE_UNCHANGED=0
MODULE_RESTART_DUE=0
if DEST=$(so_in_place "$SRC" "$MODULES_PATH" "$FALLBACK_SO_DIR"); then
    MODULE_UNCHANGED=1
    # Unchanged by this run.  An update before it may have changed the file
    # without nginx having been restarted since: that restart is still to do,
    # and this is the run whose output says so.
    if nginx_has_old_module "$DEST"; then
        MODULE_RESTART_DUE=1
        echo "  module unchanged ($DEST) -- left in place; the nginx that is running has an earlier one loaded"
    else
        echo "  module unchanged ($DEST) -- left in place; nginx does not need a restart for it"
    fi
else
    DEST=$(install_so "$SRC" "$MODULES_PATH" "$FALLBACK_SO_DIR") || {
        echo "ERROR: could not write the module to $MODULES_PATH nor $FALLBACK_SO_DIR. Skipping placement." >&2
        echo "  Once one of them can be written (is the disk full?), run   sh $PLUGIN_BASE/place-module.sh" >&2
        place_none "the module for nginx ${HOST_VER} could not be written to $MODULES_PATH nor $FALLBACK_SO_DIR"
        exit $?
    }
fi
if [ "$DEST" = "$FALLBACK_SO_DIR/$SO_NAME" ]; then
    echo "  modules-path $MODULES_PATH is not writable (immutable /usr?) -> placed under $FALLBACK_SO_DIR"
    echo "  note: SELinux-enforcing hosts may need a local label before nginx can load from there:"
    echo "        semanage fcontext -a -t lib_t '$FALLBACK_SO_DIR(/.*)?' && restorecon -R $FALLBACK_SO_DIR"
else
    # Placed at the conventional path: drop a stale fallback copy from an
    # earlier read-only phase so exactly one .so exists on the host.
    rm -f "$FALLBACK_SO_DIR/$SO_NAME" 2>/dev/null
fi

# ---- 5. selinux ----
if command -v restorecon >/dev/null 2>&1; then
    restorecon -F "$DEST" 2>/dev/null || true
fi

[ "$MODULE_UNCHANGED" = 1 ] || echo "  installed: $DEST"

# ---- 7. auto-place load_module ----
# Drop into the distro-conventional main-scope include dir (=
# /etc/nginx/modules-enabled/, /usr/share/nginx/modules/ or
# /etc/nginx/modules/).  Otherwise edit nginx.conf and add the line at the top
# (= outside http {}).  This is so it works on every distro out of the box.
#
# Tag the directive so it's recognizable as package-managed when it lands in the
# host nginx.conf (= the no-include-dir fallback below): a config-management tool
# or operator reading nginx.conf sees it's auto-added, not a hand edit, and the
# package's removal takes out the line that carries the tag and no other
# (unwire_module).  One line, so no begin/end block is needed.
LOAD_LINE="load_module \"$DEST\";  $LOAD_TAG, removed on uninstall"
LOAD_DROPPED=""
# The conf this run wrote, for the note the removal reads (wired_record).
DROP_PLACED=""

# A line this package itself wrote into nginx.conf stays where it is, and no
# conf is put beside it: nginx refuses a module loaded twice.  That is where
# the line went on every host whose directory an earlier version did not find
# -- every Alpine install through 0.1.55 (see main_include_dir).  It is not
# moved into the directory either: a downgrade looks for the line where its
# own placer left it.  The block for a host without a directory, below, keeps
# the path in it current.
OWN_LINE=""
if grep -q "^[[:space:]]*load_module.*ngx_http_unmask_module.*$LOAD_TAG" "$NGINX_CONF" 2>/dev/null; then
    OWN_LINE=1
fi

if [ "$SELFBUILT_NGINX" = 1 ]; then
    # unmask's own directory, which that nginx includes -- or will: the last
    # lines of this run name the include to add.  Not the directory of the
    # first include its nginx.conf happens to carry (main_include_dir), which
    # there is as likely a stream block's as a place for modules.
    mkdir -p "$OWN_MAIN_DIR" 2>/dev/null && chmod 0755 "$OWN_NGINX_DIR" "$OWN_MAIN_DIR" 2>/dev/null
fi
if [ -r "$NGINX_CONF" ] || [ "$SELFBUILT_NGINX" = 1 ]; then
    if [ "$SELFBUILT_NGINX" = 1 ]; then
        INCLUDE_DIR=$OWN_MAIN_DIR
    else
        INCLUDE_DIR=$(main_include_dir)
    fi
    if [ -n "$INCLUDE_DIR" ] && [ -d "$INCLUDE_DIR" ] && [ -n "$OWN_LINE" ]; then
        # A conf of ours beside the line: one of the two has to go.
        rm -f "$INCLUDE_DIR/$LOAD_CONF" 2>/dev/null
    elif [ -n "$INCLUDE_DIR" ] && [ -d "$INCLUDE_DIR" ]; then
        DROP="$INCLUDE_DIR/$LOAD_CONF"
        # Idempotency across FOREIGN wiring, not just our own file.  An
        # operator may already load the module themselves -- a hand-added
        # line in nginx.conf (the docs used to show exactly that) or their
        # own conf in this include dir.  This script runs before EVERY nginx
        # start via the service drop-in, so unconditionally dropping ours
        # next to theirs makes nginx -t fail with "module is already
        # loaded", and the verify fail-safe below then strips the module --
        # a self-inflicted outage on a perfectly healthy setup.  Skip (and
        # remove a stale drop of ours) when any other load_module for this
        # module exists (LOAD_LIVE: one that is commented out does not count);
        # overwriting OUR OWN previous drop stays fine (= the normal re-pick
        # path).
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
            if [ "$SELFBUILT_NGINX" = 1 ]; then
                echo "  note: that line names a file no upgrade keeps current.  In its place,"
                echo "        include $OWN_MAIN_DIR/*.conf;   follows every upgrade of unmask and of nginx."
            fi
            LOAD_DROPPED=1
        elif conf_drop "$DROP" "$LOAD_LINE"; then
            echo "  load_module conf: $DROP"
            DROP_PLACED=$DROP
            LOAD_DROPPED=1
        elif [ -e "$DROP" ]; then
            # The one there says something else and cannot be replaced.  A line
            # beside it would have nginx load the module twice; nginx -t, below,
            # says whether that one still does.
            echo "  WARNING: could not bring $DROP up to date (no room on the disk, or read-only)."
            LOAD_DROPPED=1
        fi
        # (Neither: a directory that cannot be written to, /usr on a host that
        # keeps it read-only.  The line goes into nginx.conf, below.)
    fi
fi

# Whether the line in nginx.conf that loads the module names $DEST.
line_names_dest() {
    case "$(grep "$LOAD_LIVE" "$NGINX_CONF" 2>/dev/null)" in
        *"load_module \"$DEST\""*) return 0 ;;
    esac
    return 1
}

# (A line already there and right needs no write: an nginx.conf that cannot be
# written is then no reason for the warning below.)
if [ -z "$LOAD_DROPPED" ] && [ "$SELFBUILT_NGINX" != 1 ] && { [ -w "$NGINX_CONF" ] || line_names_dest; }; then
    # No main-scope include dir found (= e.g. CentOS 6 nginx.org 1.18), or
    # the line is in nginx.conf from an earlier run -> edit nginx.conf
    # directly and idempotently add load_module at the top.
    if ! grep -q "$LOAD_LIVE" "$NGINX_CONF"; then
        # Insert at the very top of nginx.conf (= keep existing lines,
        # add load_module as line 1).
        # Atomic edit: build the new file in a sibling tmp + rename(2) so a
        # SIGKILL / power loss between truncate and write doesn't leave
        # nginx.conf empty or half-written (= next `nginx -t` would die).
        # conf_rewrite keeps the file's mode and owner, and writes the file a
        # symlink names.  What conf_mask left of a line of ours goes.
        tmp="$NGINX_CONF.tmp.$$"
        if { echo "$LOAD_LINE" && sed "/#oad_module[[:space:]].*$LOAD_TAG/d" "$NGINX_CONF"; } > "$tmp" 2>/dev/null &&
           conf_rewrite "$NGINX_CONF" "$tmp"; then
            echo "  load_module added to: $NGINX_CONF (= at the top of main scope)"
            LOAD_DROPPED=1
        else
            rm -f "$tmp" 2>/dev/null
        fi
    elif line_names_dest; then
        echo "  load_module already present in $NGINX_CONF (= idempotent skip)"
        LOAD_DROPPED=1
    else
        # A line exists but points at a different .so path — the module moved
        # between the modules path and the immutable-/usr fallback dir.
        # Replace it, or nginx keeps loading a stale copy that can be
        # ABI-incompatible after the next host-nginx upgrade.
        tmp="$NGINX_CONF.tmp.$$"
        # (grep -v answers 1 when the line it drops was the file's only one.)
        if { echo "$LOAD_LINE"; grep -v "$LOAD_LIVE" "$NGINX_CONF"; [ $? -le 1 ]; } > "$tmp" 2>/dev/null &&
           conf_rewrite "$NGINX_CONF" "$tmp"; then
            echo "  load_module path updated in: $NGINX_CONF (-> $DEST)"
        else
            rm -f "$tmp" 2>/dev/null
        fi
        LOAD_DROPPED=1
    fi
fi

if [ -z "$LOAD_DROPPED" ]; then
    echo ""
    echo "  WARNING: could not auto-place load_module.  Add this by hand:"
    echo "             at the top of $NGINX_CONF (= outside http {})"
    echo "               $LOAD_LINE"
fi

# One conf on the host, as there is one .so: with the module wired above, the
# conf an earlier run put elsewhere goes.  nginx.conf has changed since -- its
# includes in another order, or that directory's further down -- and nginx may
# still read the file: it refuses the module a second time, or that late.  Not
# across a change of nginx, though: one built from source reads unmask's own
# directory, a distribution's never does, and either may still be started.
# The same file by another path (an include that goes through a link by now) is
# the one just written.
if [ -n "$LOAD_DROPPED" ] && [ "$SELFBUILT_NGINX" != 1 ] && [ -r "$WIRED_STATE" ]; then
    while read -r _ow_k _ow_p; do
        case "$_ow_k:$_ow_p" in
            "conf:$DROP_PLACED"|"conf:$OWN_MAIN_DIR/"*) ;;
            conf:/*/"$LOAD_CONF") [ "$_ow_p" -ef "$DROP_PLACED" ] || rm -f "$_ow_p" 2>/dev/null ;;
        esac
    done < "$WIRED_STATE"
fi

# Where the module went and, when this run wrote one, the conf that loads it:
# the fail-safe and the package's removal take them away from there.
wired_record "$DEST" "$DROP_PLACED"

# Wire http.inc into http {} scope now that the native plugin .so is present.
# unmask-web-nginx also creates this symlink (gated on the .so), so doing it here
# too makes install order between the two packages irrelevant; http.inc carries
# the C-module directives + plugin-variable maps that only load with this .so.
if [ -e "$DEST" ]; then
    PINCDIR=$(http_inc_dir)
    mkdir -p "$PINCDIR" /var/lib/unmask/nginx
    # unmask's own directories for a self-built nginx are root's and readable,
    # whatever umask this ran under.
    [ "$SELFBUILT_NGINX" = 1 ] && chmod 0755 "$OWN_NGINX_DIR" "$OWN_HTTP_DIR" "$OWN_SO_DIR" 2>/dev/null
    PSRC=/var/lib/unmask/nginx/http.inc
    # An empty http.inc where there is none, for the link to name a file.
    # Beside the name and renamed over it, as the fail-safe's marker is
    # (_pm_marker): the directory is the unmask user's, and a dangling link
    # at the name had this script create its target.
    if [ ! -e "$PSRC" ]; then
        if _ph_tmp=$(mktemp "$PSRC.XXXXXX" 2>/dev/null) && chmod 0644 "$_ph_tmp" 2>/dev/null; then
            [ -L "$PSRC" ] && rm -f "$PSRC" 2>/dev/null
            mv -f "$_ph_tmp" "$PSRC" 2>/dev/null || rm -f "$_ph_tmp" 2>/dev/null
        else
            rm -f "${_ph_tmp:-}" 2>/dev/null
        fi
    fi
    http_inc_link "$PINCDIR"
    web_links_in "$PINCDIR"
fi

# Final gate: now that the .so + load_module + http.inc are wired, make sure the
# result actually loads.  If unmask broke `nginx -t` (bad render, missing map,
# ABI surprise), strip the wiring so nginx still starts; a non-unmask failure is
# left for the operator.
verify_or_disable
if _pm_left_without; then
    # Placed, and out again.  The lines below are for a module that is there,
    # and so is the 0 at the end.
    [ "$SELFBUILT_NGINX" = 1 ] && nginx_bin_note
    exit 1
fi

if [ "$SELFBUILT_NGINX" = 1 ]; then
    # The build the module is now in place for.
    nginx_bin_note
    # In place for this build, with the include lines missing: that is what
    # the marker says from here on, not what took the module out before.
    if [ -e "$FAILSAFE_MARKER" ] && _pm_module_wired && ! _pm_scope_included; then
        _tl_miss=$(own_includes_missing | tr '\n' ' ')
        _tl_why="$NGINX_CONF does not include unmask's directories (missing: ${_tl_miss% }); the module is in place for nginx ${HOST_VER}"
        if _pm_http_included; then
            _pm_marker "$_tl_why"
        elif _pm_marker_inert; then
            _pm_marker "$_tl_why" inert
        else
            _pm_marker "$_tl_why" inert
            _pm_render || true
        fi
    fi
    # The two include lines, as long as one is missing.
    own_includes_say unmask-plugin-nginx
fi

echo ""
echo "next steps (= on the nginx side):"
echo "  1. (web-nginx package handles 'include /var/lib/unmask/nginx/http.inc' via a symlink)"
if [ "$MODULE_RESTART_DUE" = 1 ]; then
    echo "  2. An earlier update changed the module file, and nginx has not been restarted since:"
    _ns_what="     restart nginx (a reload keeps the old module)"
else
    _ns_what="  2. The module file changed: restart nginx (a reload keeps the old module)"
fi
if [ "$MODULE_UNCHANGED" = 1 ] && [ "$MODULE_RESTART_DUE" = 0 ]; then
    echo "  2. The module did not change, so nginx needs nothing for it; a reload applies config changes as usual."
elif [ "$SELFBUILT_NGINX" = 1 ]; then
    echo "$_ns_what, the way"
    echo "       this nginx is restarted -- its service, its init script or its panel."
else
    # nginx loads a module only at startup: a reload keeps running the old one.
    echo "$_ns_what --"
    _ns_restart=$(service_restart_cmd nginx)
    if [ -n "$_ns_restart" ]; then
        echo "       nginx -t && $_ns_restart"
    else
        echo "       nginx -t, and then the way nginx is started on this host."
    fi
fi
if [ "$SELFBUILT_NGINX" = 1 ]; then
    # nginx loads a module built for exactly its own version and options.  A
    # distribution's nginx is started by a unit this package hooks into, and
    # the module is picked again before every start.  This one may be built
    # again and tested by whatever built it before any service starts it: the
    # watch on its binary takes unmask out for that (--nginx-changed).
    if [ -d "$SYSTEMD_RUN_DIR" ] && [ -f "$WATCH_UNIT" ]; then
        echo "  3. When this nginx is built again -- another version, other options, by hand or by a panel --"
        echo "     unmask takes its module out the moment the binary changes (unmask-nginx-binary.path), so the new"
        echo "     build loads its configuration; the module for that build is placed before nginx's service starts."
        echo "     A panel that tests the new build before it replaces this one finds the module out as well"
        echo "     (unmask-nginx-build.path).  Started some other way, run   sh $PLUGIN_BASE/place-module.sh   once it is built."
    else
        echo "  3. When this nginx is built again -- another version, other options -- run"
        echo "       sh $PLUGIN_BASE/place-module.sh"
        echo "     BEFORE it is started: it places the module for the new build, or takes"
        echo "     the module out when there is none, so that nginx starts either way."
    fi
fi

exit 0
} 9>&-  # what runs under the lock
