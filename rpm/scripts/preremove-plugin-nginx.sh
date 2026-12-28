#!/bin/sh
# preremove for unmask-plugin-nginx (both variants: the bundle with a module
# per nginx version, and the single-nginx one).
#
# Takes away what the postinstall put into nginx -- the module file and the
# load_module that names it -- from where it was put, and then says what is
# left for the operator: a load_module of their own, the lines of their
# server blocks that include unmask's files, and whether nginx still loads
# its configuration.  nginx itself is neither reloaded nor restarted from
# here.  Skipped on upgrade ($1=1) (= the new version overwrites the same path).

# Only on a genuine removal.  rpm: $1="0"; dpkg: $1="remove".  apk passes the
# package version string as $1, and nfpm wires this as apk's pre-deinstall hook
# (= uninstall-only by spec, upgrades use a separate pre-upgrade hook), so from
# apk this is always a removal (= same idiom as postremove.sh).  Without this,
# `apk del unmask-plugin-nginx` would leave the .so and the load_module .conf
# behind.
do_remove=0
case "${1:-0}" in
    0|remove) do_remove=1 ;;
    [0-9]*.*) [ ! -d /lib/apk ] || do_remove=1 ;;
esac
[ "$do_remove" = 1 ] || exit 0

SO_NAME=ngx_http_unmask_module.so
# The module's home on a host whose /usr is read-only (see place-module.sh).
FALLBACK_SO_DIR=/var/lib/unmask/plugin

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

# The configuration this removal reads -- and, where it is a distribution's,
# takes its own line out of.  SELFBUILT_NGINX=1 is the nginx whose files are
# left alone: what was put there for it sits in unmask's own directories.
NGINX_CONF=$(nginx_conf_path)
SELFBUILT_NGINX=0
[ "$NGINX_CONF" = "$PACKAGED_NGINX_CONF" ] || SELFBUILT_NGINX=1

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

# >>> leftover >>>
# What a removal leaves for the operator: the lines of their own configuration
# that include unmask's files, and whether nginx still loads the whole.  (The
# postinstall of unmask-web-nginx reads the same files for what still uses
# forward-auth.)
#
# The lines between the two markers are the same, byte for byte, in
# preremove-plugin-nginx.sh, postremove-web-nginx.sh and
# postinstall-web-nginx.sh (uninstall_test.sh fails when they differ).  A copy
# in each: a package script runs alone, and the other package -- with every
# file it shipped -- may be gone by then.

# nginx_conf_files: what nginx reads -- nginx.conf and the files it includes,
# includes of includes too -- one path per line (a file reached twice is
# listed twice).  A relative include is read against nginx.conf's directory,
# as nginx reads it, and a mask is expanded by the shell.  Only these count:
# a line in a file nginx never includes (a disabled site, an editor's backup)
# stops nothing.  Each level is read in one pass (comments dropped, one
# directive per line), so a host with thousands of sites costs a handful of
# processes, not a handful per site.
nginx_conf_files() {
    [ -r "$NGINX_CONF" ] || return 0
    _cf_ifs=$IFS
    IFS='
'
    set -f
    _cf_level=$NGINX_CONF
    _cf_depth=0
    # Eight levels: an include that leads back to itself ends here.
    while [ -n "$_cf_level" ] && [ "$_cf_depth" -lt 8 ]; do
        printf '%s\n' "$_cf_level"
        _cf_next=""
        for _cf_p in $(sed 's/#.*//' $_cf_level 2>/dev/null | tr '{};' '\n\n\n' |
                       sed -n 's/^[[:space:]]*include[[:space:]]\{1,\}\(.*[^[:space:]]\)[[:space:]]*$/\1/p' | tr -d "\"'"); do
            case "$_cf_p" in
                /*) ;;
                *) _cf_p="${NGINX_CONF%/*}/$_cf_p" ;;
            esac
            set +f
            for _cf_m in $_cf_p; do
                [ -f "$_cf_m" ] && _cf_next="$_cf_next
$_cf_m"
            done
            set -f
        done
        _cf_level=$(printf '%s\n' "$_cf_next" | sed '/^$/d' | sort -u)
        _cf_depth=$((_cf_depth + 1))
    done
    set +f
    IFS=$_cf_ifs
}

# unmask_include_lines <ERE>: the lines, in what nginx reads, that include a
# file whose path matches the ERE -- "    file:line: text", ready to print.
# unmask's own files are left out: they include each other (server.inc may
# include protect.inc), and those are not lines for the operator to edit.
unmask_include_lines() {
    _il_files=$(nginx_conf_files | sort -u | grep -v -e '^/var/lib/unmask/' -e '^/etc/unmask/')
    [ -n "$_il_files" ] || return 0
    _il_ifs=$IFS
    IFS='
'
    set -f
    grep -nE "^([^#]*[[:space:];{}])?include[[:space:]]+[\"']?($1)[\"']?[[:space:]]*;" /dev/null $_il_files 2>/dev/null |
        sed 's/^\([^:]*:[0-9]*:\)[[:space:]]*/    \1 /'
    set +f
    IFS=$_il_ifs
}

# nginx_t_report <package>: run nginx -t and say what it answered; 0 when it
# passes.  nginx itself is left alone, neither reloaded nor restarted.
nginx_t_report() {
    if _nt_out=$(nginx_test -t 2>&1); then
        echo "$1: 'nginx -t' passes."
        return 0
    fi
    echo "$1: WARNING -- 'nginx -t' does NOT pass.  nginx was not touched: it keeps running on the"
    echo "  configuration it has loaded, and a reload or restart fails until this is fixed:"
    printf '%s\n' "$_nt_out" | sed 's/^/    /'
    return 1
}
# <<< leftover <<<

# ---- 0. the watches on a self-built nginx ----
# place-module.sh writes them for an nginx built from source -- one on its
# binary, one for a build under its prefix -- and the postinstall enables
# them; their services go with the package's files.  And the placer's notes
# -- the build the module was placed for, what that nginx's configuration
# included, the trial a module passed -- which sit beside the module's home on
# a read-only /usr (removed below, when it is empty).
#
# The build's goes first, with its service: while an nginx is being built
# that one is at work, and would place the module again when it ends.
WATCH_UNIT=/etc/systemd/system/unmask-nginx-binary.path
BUILD_WATCH_UNIT=/etc/systemd/system/unmask-nginx-build.path
for _wu in "$BUILD_WATCH_UNIT" "$WATCH_UNIT"; do
    [ -f "$_wu" ] || continue
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl disable --now "${_wu##*/}" >/dev/null 2>&1 || true
        [ "$_wu" = "$BUILD_WATCH_UNIT" ] && systemctl stop unmask-nginx-build.service >/dev/null 2>&1
    fi
    rm -f "$_wu"
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload 2>/dev/null || true
    fi
    if [ "$_wu" = "$WATCH_UNIT" ]; then
        echo "unmask-plugin-nginx: removed the watch on the nginx binary ($_wu)"
    else
        echo "unmask-plugin-nginx: removed the watch for a build of nginx ($_wu)"
    fi
done
rm -f "$FALLBACK_SO_DIR/.nginx-binary" "$FALLBACK_SO_DIR/.nginx-includes" "$FALLBACK_SO_DIR/.module-tried" 2>/dev/null

# ---- 1. the module and its load_module ----
# Whether or not nginx is still installed: this used to stop right here
# without it, and left the conf for the next nginx to fail on.
unwire_module remove

# A load_module the operator wrote themselves is theirs to remove.  Whether it
# still loads anything is nginx's to say: a dlopen() failure on the module's
# name means it named the file removed above (the usual case -- a line added
# by hand, pointing at the modules path), and then no module is left.
MODULE_GONE=1
if [ -n "$UNWIRE_FOREIGN" ]; then
    MODULE_GONE=0
    if command -v nginx >/dev/null 2>&1 && ! FOREIGN_T=$(nginx_test -t 2>&1); then
        case "$FOREIGN_T" in
            *"dlopen()"*ngx_http_unmask_module*) MODULE_GONE=1 ;;
        esac
    fi
    echo "unmask-plugin-nginx: left as it is -- a load_module for the unmask module that this package did not write:"
    printf '%s\n' "$UNWIRE_FOREIGN" | sed 's/^\([^:]*:[0-9]*:\)[[:space:]]*/    \1 /'
    if [ "$MODULE_GONE" = 1 ]; then
        echo "  It names the module file removed above: nginx does not start until that line is removed too."
    fi
fi

# The include for rendered.conf that early versions of this package dropped.
if [ -f /etc/nginx/conf.d/10-unmask-rendered.conf ]; then
    rm -f /etc/nginx/conf.d/10-unmask-rendered.conf
    echo "unmask-plugin-nginx: removed /etc/nginx/conf.d/10-unmask-rendered.conf"
fi

# ---- 2. http.inc, and the operator's own includes ----
# http.inc as rendered for the module sets the module's directives
# (unmask_bv_secret and the rest), and nginx stops at the first of them once
# the module is gone.  So the link that loads it -- 00-unmask.conf, which this
# package and unmask-web-nginx both create -- goes with the module.  It stays
# when http.inc is the one rendered without the module (the fail-safe's): that
# one names none of those directives, and what includes it still loads.  That
# is the rule unmask-web-nginx's postinstall applies from its side.  And it
# stays while a module of the operator's own loads.
#
# Whichever package takes that link away -- this one, or unmask-web-nginx
# when it is removed first -- is the one whose removal stops the operator's
# includes of server.inc / protect.inc from loading, and the one that names
# them.  The other finds no link and says nothing about them, so each line is
# listed once, whichever order the packages go in.
HTTP_INC=/var/lib/unmask/nginx/http.inc
if [ "$MODULE_GONE" = 1 ] && grep -q '^[[:space:]]*unmask_bv_secret[[:space:]]' "$HTTP_INC" 2>/dev/null; then
    HTTP_INC_WAS_LOADED=0
    for link in /etc/nginx/conf.d/00-unmask.conf /etc/nginx/http.d/00-unmask.conf "$OWN_HTTP_DIR/00-unmask.conf"; do
        if [ -L "$link" ] && [ "$(readlink "$link")" = "$HTTP_INC" ]; then
            rm -f "$link"
            echo "unmask-plugin-nginx: removed $link (it loaded http.inc, which nginx cannot read without the module)"
            HTTP_INC_WAS_LOADED=1
        fi
    done
    LEFT=$(unmask_include_lines '/var/lib/unmask/nginx/(http|server|protect)[.]inc')
    # An include of http.inc written by hand loaded it just as the link did.
    case "$LEFT" in
        */var/lib/unmask/nginx/http.inc*) HTTP_INC_WAS_LOADED=1 ;;
    esac
    if [ "$HTTP_INC_WAS_LOADED" = 1 ] && [ -n "$LEFT" ]; then
        echo "unmask-plugin-nginx: your nginx configuration still includes files that nginx cannot read without the module."
        echo "  Remove these lines before the next nginx reload or restart:"
        printf '%s\n' "$LEFT"
    fi
fi

# ---- 3. does nginx still load its configuration? ----
if command -v nginx >/dev/null 2>&1; then
    if nginx_t_report unmask-plugin-nginx && [ "$UNWIRE_REMOVED" = 1 ] && [ "$MODULE_GONE" = 1 ]; then
        echo "  → nginx was NOT restarted.  Restart it when you choose, to run without the module:"
        _pr_restart=$(service_restart_cmd nginx)
        if [ -n "$_pr_restart" ]; then
            echo "    sudo $_pr_restart"
        else
            echo "    the way nginx is started on this host."
        fi
    fi
fi

exit 0
