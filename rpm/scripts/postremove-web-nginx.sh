#!/bin/sh
# unmask-web-nginx postremove.  Takes the links the postinstall created out of
# nginx's http block, then says what that leaves for the operator: the lines
# of their own server blocks that include unmask's files, and whether nginx
# still loads its configuration.
# We do NOT auto-reload (= the file may still exist via rpm/deb type=config|noreplace).

# Remove the symlinks the postinstall created (= prevents dangling links), but
# ONLY on a genuine uninstall — not on upgrade/reinstall.  rpm runs the OLD
# package's %postun *after* the new package's %post during an upgrade, so an
# unconditional rm here would delete the symlinks the new %post just created.
# rpm passes $1=0 on final removal ($1>=1 on upgrade); dpkg passes
# "remove"/"purge" on removal and "upgrade" on upgrade.
# Decide whether this invocation is a real removal (= clean symlinks) or an
# upgrade / reinstall (= keep them so the new %post-created links are not
# nuked).  Argument conventions vary:
#   rpm:   $1 = "0" on final remove, "1..." on upgrade
#   dpkg:  $1 = "remove" / "purge" on remove, "upgrade" on upgrade
#   apk:   $1 = the package version string (= "0.1.0"); there is no built-in
#          upgrade distinction at this hook since apk has separate pre/post-
#          upgrade hooks, so post-deinstall here always means uninstall.
#
# What is left is said once, at the removal: dpkg calls this again for the
# purge that follows a remove, with nothing new to say.  And never on an
# upgrade -- this used to end every upgrade with "snippet removed", of a
# snippet that was still there.
do_cleanup=0
do_report=0
case "${1:-}" in
    0|remove) do_cleanup=1; do_report=1 ;;
    purge)    do_cleanup=1 ;;
    # apk's post-deinstall is uninstall-only by spec.
    [0-9]*.*) [ ! -d /lib/apk ] || { do_cleanup=1; do_report=1; } ;;
esac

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

# The configuration whose includes are read below: a distribution's, or that
# of an nginx built from source -- whose own files this package never wrote
# to, and whose links sit in unmask's own http directory.
NGINX_CONF=$(nginx_conf_path)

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

# Whether this removal is the one that takes http.inc out of nginx (see below).
HAD_HTTP_INC=0

if [ "$do_cleanup" = 1 ]; then
    rm -f /etc/nginx/conf.d/00-unmask-maphash.conf /etc/nginx/http.d/00-unmask-maphash.conf
    for link in /etc/nginx/conf.d/00-unmask.conf \
                /etc/nginx/conf.d/00-unmask-upstream.conf \
                /etc/nginx/conf.d/zz-unmask-fa-lbtrust.conf \
                /etc/nginx/conf.d/00-unmask-fa-lbtrust.conf \
                /etc/nginx/conf.d/00-unmask-rendered.conf \
                /etc/nginx/http.d/00-unmask.conf \
                /etc/nginx/http.d/00-unmask-upstream.conf \
                /etc/nginx/http.d/zz-unmask-fa-lbtrust.conf \
                /etc/nginx/http.d/00-unmask-fa-lbtrust.conf \
                /etc/nginx/http.d/00-unmask-rendered.conf \
                "$OWN_HTTP_DIR/00-unmask.conf" \
                "$OWN_HTTP_DIR/00-unmask-upstream.conf" \
                "$OWN_HTTP_DIR/zz-unmask-fa-lbtrust.conf"; do
        if [ -L "$link" ]; then
            case "$link" in
                */00-unmask.conf) HAD_HTTP_INC=1 ;;
            esac
            rm -f "$link"
        fi
    done
    # unmask's own http directory for a self-built nginx: gone with its links
    # (the include of it in that nginx's nginx.conf reads as nothing then).
    rmdir "$OWN_HTTP_DIR" 2>/dev/null
    rmdir "$OWN_NGINX_DIR" 2>/dev/null     # unless unmask-plugin-nginx still has its own in it

    # The SELinux runtime-label drop-in exists only to let nginx (httpd_t)
    # write the daemon's log socket, so it has no reason to outlive this
    # package.  postinstall writes it only where semanage is unavailable;
    # removing it when it is absent is a no-op.
    #
    # On an uninstall only, like the links above.  It used to sit outside this
    # block, so every rpm upgrade deleted it: rpm runs the old package's
    # postremove after the new one's postinstall has written it, and from the
    # daemon's next start (or the next boot) nginx could no longer write the
    # log socket -- native mode recorded zero events again.
    UNMASK_SELINUX_DROPIN=/etc/systemd/system/unmask.service.d/10-unmask-selinux-runtime.conf
    if [ -f "$UNMASK_SELINUX_DROPIN" ]; then
        rm -f "$UNMASK_SELINUX_DROPIN"
        rmdir /etc/systemd/system/unmask.service.d 2>/dev/null || true
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    # The file-context rule postinstall makes where there is semanage, in the
    # spelling this host's policy took.
    if command -v semanage >/dev/null 2>&1; then
        for rule in '/run/unmask(/.*)?' '/var/run/unmask(/.*)?'; do
            awk -v rule="$rule" '$1 == rule { n = 1 } END { exit !n }' \
                /etc/selinux/*/contexts/files/file_contexts.local 2>/dev/null &&
                semanage fcontext -d "$rule" >/dev/null 2>&1
        done
    fi
fi

if [ "$do_report" = 1 ]; then
    # The operator's own server blocks still include unmask's files, which
    # the data-is-kept rule leaves on disk -- but the upstream and the maps
    # they name were in the links removed above, so nginx stops at them.
    #
    # The forward-auth snippets -- this package's until 0.1.62, and still on
    # disk where dpkg kept them -- are always named.  The
    # module's server.inc / protect.inc are named by whichever package takes
    # http.inc out of nginx: this one when the link was still there, and
    # unmask-plugin-nginx when it went first (its preremove removes the link
    # with the module, and lists them).  So each line is listed once,
    # whichever order the packages go in.
    LEFT_RE='/etc/unmask/forward-auth/(server|protect)[.]inc'
    if [ "$HAD_HTTP_INC" = 1 ]; then
        LEFT_RE='(/var/lib/unmask/nginx|/etc/unmask/forward-auth)/(server|protect)[.]inc'
    fi
    LEFT=$(unmask_include_lines "$LEFT_RE")
    if [ -n "$LEFT" ]; then
        echo "unmask-web-nginx: your nginx configuration still includes files that nginx cannot read without this package."
        echo "  Remove these lines before the next nginx reload or restart:"
        printf '%s\n' "$LEFT"
    fi
    if command -v nginx >/dev/null 2>&1; then
        if nginx_t_report unmask-web-nginx; then
            # Do NOT reload/restart nginx here -- touching the running web
            # server is the operator's call, as in the postinstall.
            echo "  → nginx was NOT reloaded.  Apply when you choose:  sudo nginx -s reload"
            _pw_restart=$(service_restart_cmd nginx)
            if [ -n "$_pw_restart" ]; then
                echo "    (a restart instead, if unmask-plugin-nginx was removed as well:  sudo $_pw_restart)"
            else
                echo "    (a restart instead, if unmask-plugin-nginx was removed as well)"
            fi
        fi
    fi
fi

exit 0
