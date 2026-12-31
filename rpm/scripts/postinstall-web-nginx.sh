#!/bin/sh
# unmask-web-nginx postinstall.
#
# Role:
#   1. Place upstream auto-load symlinks in /etc/nginx/conf.d/
#       00-unmask-upstream.conf -> /var/lib/unmask/nginx/upstream.conf
#         (= so proxy_pass http://unmask_daemon; resolves in every server block. shared by both modes)
#       00-unmask.conf          -> /var/lib/unmask/nginx/http.inc
#         (= JA4 maps / log_format etc.  Only with the module in place, whose
#            directives it sets -- or while the plugin's fail-safe has it
#            rendered without them.)
#   2. Validate syntax with nginx -t, and say whether this run left anything
#      for nginx to apply (nginx itself is never reloaded from here)
#   3. Print the setup wizard URL + token

echo "unmask-web-nginx: installing nginx integration..."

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

# The configuration whose includes are read for what still uses forward-auth
# (near the end): a distribution's, or that of an nginx built from source.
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

# SELFBUILT_NGINX=1: an nginx built from source, whose files this package
# leaves alone.  What it wires goes into unmask's own http directory, which
# the operator includes once (the last lines of this run say so while the
# include is missing).
SELFBUILT_NGINX=0
nginx_is_packaged || SELFBUILT_NGINX=1

# HAVE_NGINX=0: no nginx on the host.  The packages install none (rpm and deb
# name it as a suggestion), so this is a state to meet: the snippets are
# wired where a packaged nginx reads them, and the last lines say so.
HAVE_NGINX=1
command -v nginx >/dev/null 2>&1 || HAVE_NGINX=0

# NGINX_LACKS: what this nginx was built without, of what the files wired
# below need from it (nginx_missing: the realip module).  Such an nginx would
# not load its configuration with them included, so nothing is wired into it,
# what an earlier run wired is taken out again, and the last lines say why.
NGINX_LACKS=$(nginx_missing)

# nginx_reads: a checksum of everything nginx would load at this moment --
# nginx.conf and every file it includes, as `nginx -T` writes them out -- or
# nothing where that cannot be had: no nginx, a configuration it does not
# load, no cksum.  Read before this script wires anything and again once it
# has: the same twice, and this run changed nothing nginx reads, so it has no
# reload to name.  Only ever the checksum: what nginx writes out holds the
# module's secret.
nginx_reads() {
    command -v nginx >/dev/null 2>&1 || return 0
    command -v cksum >/dev/null 2>&1 || return 0
    _nr=$(_nl_nginx_dump | cksum 2>/dev/null) || :
    case "$_nr" in
        ''|*' 0') return 0 ;;   # nothing written out: nginx -T did not pass
    esac
    printf '%s\n' "$_nr"
}
READS_BEFORE=$(nginx_reads)

# upstream auto-load.  server.inc does `proxy_pass http://unmask_daemon;`, so
# that upstream must exist in http {} scope, and http.inc carries none:
# `unmask render-nginx` renders `upstream unmask_daemon` to
# /var/lib/unmask/nginx/upstream.conf and tracks server.bind / port there.
# Write a default-port block here too so the upstream resolves before the first
# render (install order / pre-setup); render overwrites it on the first
# settings save.
# put_own <file>: make <file> what stdin holds, a regular file of mode 0644.
#
# Written to a new file beside it and renamed over the name, never written
# through the name: /var/lib/unmask/nginx is the unmask user's directory, and
# a symbolic link left at one of the names this script fills had it -- root,
# at every install and upgrade -- write into the link's target, or create it.
# A link at the name is replaced by the file.
put_own() {
    _po_tmp=$(mktemp "$1.XXXXXX" 2>/dev/null) || return 1
    if cat > "$_po_tmp" 2>/dev/null && chmod 0644 "$_po_tmp" 2>/dev/null; then
        # A link to a directory would take the rename into that directory.
        [ -L "$1" ] && rm -f "$1" 2>/dev/null
        mv -f "$_po_tmp" "$1" 2>/dev/null && return 0
    fi
    rm -f "$_po_tmp" 2>/dev/null
    return 1
}
UPSTREAM_SRC=/var/lib/unmask/nginx/upstream.conf
[ -d /var/lib/unmask/nginx ] || mkdir -p /var/lib/unmask/nginx
# Follow server.port from config.yml (default 9477) so the upstream tracks a
# non-default admin port instead of hard-coding it.  Scoped to the top-level
# `server:` block so an unrelated `port:` (e.g. mariadb) is never picked up.
UNMASK_PORT=$(awk '
    /^server:/        { s=1; next }
    /^[^[:space:]]/   { s=0 }
    s && /^[[:space:]]+port:/ { v=$2; gsub(/[^0-9]/,"",v); if (v != "") { print v; exit } }
' /etc/unmask/config.yml 2>/dev/null)
[ -n "$UNMASK_PORT" ] || UNMASK_PORT=9477
if [ ! -e "$UPSTREAM_SRC" ] || ! grep -q 'upstream unmask_daemon' "$UPSTREAM_SRC" 2>/dev/null; then
    put_own "$UPSTREAM_SRC" <<UPSTREAM
# unmask admin upstream for forward-auth mode (install-time default).
# Port read from server.port in /etc/unmask/config.yml (= $UNMASK_PORT here;
# default 9477).  'unmask render-nginx' overwrites this from server.bind / port
# on the next settings save, so re-rendering after a port change keeps it in sync.
upstream unmask_daemon {
    server 127.0.0.1:$UNMASK_PORT;
    keepalive 16;
}
UPSTREAM
fi
# Pick the include dir that lands inside http {}.  On RHEL / Debian the stock
# nginx.conf has `include /etc/nginx/conf.d/*.conf;` inside http {}, so conf.d/
# is the right place.  Alpine inverts this: conf.d/ is included in main scope
# and http.d/ is included in http {}.  Our upstream / map files contain
# directives that only belong in http {}, so route by what the host nginx.conf
# actually does.
NGINX_INCDIR=/etc/nginx/conf.d
if [ "$SELFBUILT_NGINX" = 1 ]; then
    NGINX_INCDIR=$OWN_HTTP_DIR
elif [ -d /etc/nginx/http.d ] \
   && [ -r /etc/nginx/nginx.conf ] \
   && awk '
       /^[[:space:]]*http[[:space:]]*\{/ { in_http=1 }
       in_http && /include[[:space:]]+\/etc\/nginx\/http\.d\// { found=1 }
       /^\}/ { in_http=0 }
       END { exit !found }
     ' /etc/nginx/nginx.conf; then
    NGINX_INCDIR=/etc/nginx/http.d
fi
mkdir -p "$NGINX_INCDIR"
[ "$SELFBUILT_NGINX" = 1 ] && chmod 0755 "$OWN_NGINX_DIR" "$OWN_HTTP_DIR" 2>/dev/null
UPSTREAM_LINK=$NGINX_INCDIR/00-unmask-upstream.conf
# (Re)point our symlink at the current source -- this also migrates an older
# install whose link still points at /etc/unmask/upstream.conf to the
# /var/lib/unmask/nginx location.  Created if absent; a real file an operator
# dropped in (not a symlink) is left untouched.  A link that already names the
# source is left as it is, and nothing is said: "symlinked" used to come on
# every upgrade, for a link that had been there since the install.
if [ -n "$NGINX_LACKS" ]; then
    [ -L "$UPSTREAM_LINK" ] && rm -f "$UPSTREAM_LINK"
elif [ -L "$UPSTREAM_LINK" ] || [ ! -e "$UPSTREAM_LINK" ]; then
    if [ "$(readlink "$UPSTREAM_LINK" 2>/dev/null)" != "$UPSTREAM_SRC" ]; then
        ln -sf "$UPSTREAM_SRC" "$UPSTREAM_LINK"
        echo "unmask-web-nginx: symlinked $UPSTREAM_LINK -> $UPSTREAM_SRC"
    fi
fi

# forward-auth LB-trust gate.  It defines $unmask_fa_ja4, which `unmask
# render-nginx` fills from nginx.trusted_lb_presets (the JA4 honoured only from
# a trusted LB source IP), for the forward-auth server.inc that 0.1.63 stopped
# shipping.  It is still rendered and linked: the gateway image's nginx.conf
# includes it, and so may a configuration that lists its includes by name.
# Lay down a no-op default (always "") so the variable resolves and `nginx -t`
# passes before the first render; render overwrites it on the first settings
# save.  It is plugin-var-free, so it loads with or without the module.
#
# Load-order note: this file carries `geo`/`map` blocks, and nginx pins
# map_hash_bucket_size the moment it parses the FIRST map/geo block -- after which
# a later explicit `map_hash_bucket_size` (http.inc emits one at its top to size
# the community-bans maps) is a fatal "directive is duplicate" that the plugin's
# place-module fail-safe then reacts to by stripping ALL unmask wiring.  So this
# gate MUST load AFTER http.inc: the symlink is named "zz-..." to sort last in
# the include dir (http.inc is "00-unmask.conf"), so http.inc's sizing is parsed
# first regardless of native/forward-auth mode or postinstall order.
FA_GATE_SRC=/var/lib/unmask/nginx/forward-auth-lbtrust.conf
[ -d /var/lib/unmask/nginx ] || mkdir -p /var/lib/unmask/nginx
if [ ! -e "$FA_GATE_SRC" ]; then
    put_own "$FA_GATE_SRC" <<'FAGATE'
# unmask forward-auth LB-trust gate (no-op default; overwritten by `unmask render-nginx`).
geo $realip_remote_addr $unmask_fa_lb_vendor { default ""; }
map $unmask_fa_lb_vendor $unmask_fa_ja4 { default ""; }
FAGATE
fi
# Migrate the pre-fix name: 00-unmask-fa-lbtrust.conf sorted BEFORE http.inc and
# tripped the map_hash duplicate, so drop it in both candidate include dirs.
rm -f /etc/nginx/conf.d/00-unmask-fa-lbtrust.conf /etc/nginx/http.d/00-unmask-fa-lbtrust.conf
FA_GATE_LINK=$NGINX_INCDIR/zz-unmask-fa-lbtrust.conf
if [ -n "$NGINX_LACKS" ]; then
    [ -L "$FA_GATE_LINK" ] && rm -f "$FA_GATE_LINK"
elif [ -L "$FA_GATE_LINK" ] || [ ! -e "$FA_GATE_LINK" ]; then
    if [ "$(readlink "$FA_GATE_LINK" 2>/dev/null)" != "$FA_GATE_SRC" ]; then
        ln -sf "$FA_GATE_SRC" "$FA_GATE_LINK"
        echo "unmask-web-nginx: symlinked $FA_GATE_LINK -> $FA_GATE_SRC"
    fi
fi

# JA4 maps auto-load -- NATIVE mode only.  http.inc emits C-module directives
# (unmask_bv_secret / unmask_ban_file / ...) and maps over plugin-provided
# variables ($client_ja4 / $unmask_bv_kind), so loading it WITHOUT the plugin
# makes `nginx -t` abort with "unknown directive".  unmask-web-nginx depends
# only on unmask+nginx (the native module is a separate package, and the
# forward-auth snippets work without it), so wire http.inc ONLY when the
# native plugin .so is actually installed; the unmask-plugin-nginx postinstall
# also creates this symlink, so install order does not matter.  NATIVE_PLUGIN
# is what the setup banner at the end reads: the include it names is the one
# that works on this host.
#
# Or when http.inc is the one rendered without the module.  The plugin's
# fail-safe (place-module.sh) has it so while no module fits the host's nginx,
# and for as long as its marker is there; server.inc, which the operator's
# server blocks include, needs the log format http.inc defines.  With the
# link taken out for want of a .so, an update of a host that waits for its
# module ended in a second fail-safe, and the admin UI was gone from nginx.
PLUGIN_MODPATH=$(nginx -V 2>&1 | tr " " "\n" | sed -n "s|^--modules-path=||p" | head -1)
# A self-built nginx: the module is kept beside unmask's own directories,
# whatever modules path that nginx names.
[ "$SELFBUILT_NGINX" = 1 ] && PLUGIN_MODPATH=$OWN_SO_DIR
PLUGIN_SO=ngx_http_unmask_module.so
RENDERED_SRC=/var/lib/unmask/nginx/http.inc
NATIVE_PLUGIN=0
if [ -n "$NGINX_LACKS" ]; then
    :
elif [ -n "$PLUGIN_MODPATH" ] && { [ -e "$PLUGIN_MODPATH/$PLUGIN_SO" ] || [ -e "/var/lib/unmask/plugin/$PLUGIN_SO" ]; }; then
    # The second is where the placer keeps it when the first cannot be
    # written (a read-only /usr).
    NATIVE_PLUGIN=1
elif [ -e /var/lib/unmask/nginx/.native-failsafe ] && [ -e "$RENDERED_SRC" ] &&
     ! grep -q '^[[:space:]]*unmask_bv_secret[[:space:]]' "$RENDERED_SRC"; then
    NATIVE_PLUGIN=1
fi
if [ "$NATIVE_PLUGIN" = 1 ]; then
    RENDERED_LINK=$NGINX_INCDIR/00-unmask.conf
    [ -d /var/lib/unmask/nginx ] || mkdir -p /var/lib/unmask/nginx
    [ -e "$RENDERED_SRC" ] || put_own "$RENDERED_SRC" < /dev/null
    rm -f /etc/nginx/conf.d/00-unmask-rendered.conf /etc/nginx/http.d/00-unmask-rendered.conf
    if [ ! -L "$RENDERED_LINK" ] && [ ! -e "$RENDERED_LINK" ]; then
        ln -sf "$RENDERED_SRC" "$RENDERED_LINK"
        echo "unmask-web-nginx: symlinked $RENDERED_LINK -> $RENDERED_SRC"
    elif [ -L "$RENDERED_LINK" ] && [ "$(readlink "$RENDERED_LINK")" != "$RENDERED_SRC" ]; then
        ln -sf "$RENDERED_SRC" "$RENDERED_LINK"
        echo "unmask-web-nginx: repointed $RENDERED_LINK -> $RENDERED_SRC"
    fi
else
    # No native plugin: http.inc would fail nginx -t, so leave it unwired and
    # clear any stale symlink from a prior native install.
    for _stale in /etc/nginx/conf.d/00-unmask.conf /etc/nginx/http.d/00-unmask.conf "$OWN_HTTP_DIR/00-unmask.conf"; do
        [ -L "$_stale" ] && rm -f "$_stale"
    done
    # Without an nginx there is no telling which of the two it will be, and
    # with the plugin package there its postinstall is still to run: it wires
    # http.inc itself once it has placed a module.
    if [ "$HAVE_NGINX" = 1 ] && [ -z "$NGINX_LACKS" ] && [ ! -f /usr/share/unmask/plugin/place-module.sh ]; then
        echo "unmask-web-nginx: native plugin not installed -> http.inc left unwired (install unmask-plugin-nginx)"
    fi
fi

# map_hash sizing for the community-bans maps is no longer injected into
# nginx.conf.  It now lives at the top of http.inc, emitted by the admin's render
# (= nginxconf.Render), which probes nginx.conf read-only and emits
# map_hash_bucket_size / map_hash_max_size only for the directives the host has
# not already set -- so this package never edits nginx.conf for map sizing.  Drop
# any leftover snippet an older package version left in the include dirs.
rm -f /etc/nginx/conf.d/00-unmask-maphash.conf /etc/nginx/http.d/00-unmask-maphash.conf

# SELinux: nginx defaults to the httpd_t domain on RHEL-family distros, where
# the nginx auth_request directive / proxy_pass to 127.0.0.1:9477 is kernel-blocked unless the
# httpd_can_network_connect bool is on.  Without this the bot challenge never
# fires -- the visitor lands on the backend as if unmask were absent.  Auto-
# enable so install-and-go works; opt out by setting UNMASK_SKIP_SETSEBOOL=1
# before install.  Bool is persistent (-P) so it survives reboots.
# Scope note: httpd_can_network_connect is HOST-WIDE -- it lets every httpd_t
# process make outbound connections, not just unmask's nginx.  A custom policy
# module scoped to the admin port would be tighter (= v0.2 hardening); the
# conditional + opt-out here keeps this broad grant operator-visible.
if [ -z "${UNMASK_SKIP_SETSEBOOL:-}" ] \
   && command -v getenforce >/dev/null 2>&1 \
   && [ "$(getenforce 2>/dev/null)" = "Enforcing" ] \
   && command -v setsebool >/dev/null 2>&1 \
   && command -v getsebool >/dev/null 2>&1; then
    if getsebool httpd_can_network_connect 2>/dev/null | grep -q ' --> off'; then
        if setsebool -P httpd_can_network_connect 1 2>/dev/null; then
            echo "unmask-web-nginx: SELinux setsebool -P httpd_can_network_connect 1 applied"
            echo "  (= nginx can now proxy_pass to unmask.  set UNMASK_SKIP_SETSEBOOL=1 to opt out)"
        else
            echo "unmask-web-nginx: WARNING -- setsebool failed."
            echo "  -> run manually: sudo setsebool -P httpd_can_network_connect 1"
        fi
    fi
fi

# SELinux: the native log socket /run/unmask/log.sock is created by the daemon
# under var_run_t, but nginx (httpd_t) writing a var_run_t sock_file has no allow
# rule -> the dashboard cookie/crawler/countries cards silently zero and the
# error_log spams "connect() failed (13: Permission denied)" (the same denial
# 502s the opt-in unix:/run/unmask/http.sock).  Relabel the runtime dir
# httpd_var_run_t so httpd_t may write the socket.
#
# That is the file's half.  The socket behind the file has a label of its own
# (its creator's domain), which nginx must also be allowed to send to; the
# daemon sees to that itself as it makes the socket, and labels the file in
# the same step (admin/internal/selabel).  What is done here stays for the
# directory, and for a daemon from before that.
#
# semanage (policycoreutils-python-utils) is the right tool -- its fcontext rule
# is permanent, so the label survives every recreation of /run/unmask -- but it
# is NOT installed on a minimal RHEL / AlmaLinux 8.  This whole block used to be
# gated on `command -v semanage`, so on exactly those hosts it skipped in
# SILENCE: native mode then recorded zero events and the only clue was
# "Permission denied while logging to syslog" in the nginx error_log.  chcon is
# in coreutils and always present, so fall back to it, and keep the label with a
# unmask.service drop-in (ExecStartPost=+ runs as root even though the unit
# drops to User=unmask, which cannot relabel).  Never fail quietly: with SELinux
# Enforcing and neither tool, say so.
#
# /run/unmask is recreated with the default label on every START of the unit,
# not only at boot: unmask.service has RuntimeDirectory=unmask, which systemd
# removes on stop and creates afresh on start (a restart keeps it where the
# unmask package's log-socket drop-in is in place).  So the drop-in has to be in
# place for every start, and the daemon is never restarted from here -- the
# chcon below labels the directory the running daemon has now, and the drop-in
# covers each start after it.  A restart here used to follow the unmask
# package's own in the same transaction, killing that start (and any schema
# update it was applying) part way.
#
# The rule has two spellings, and a policy takes one of them.  RHEL 7 to 9 hold
# /run to be another name of /var/run and refuse a rule for /run; Fedora and
# RHEL 10 have it the other way round.  With the first alone the rule was
# refused on every RHEL host, and what followed said semanage was missing.
UNMASK_SELINUX_DROPIN=/etc/systemd/system/unmask.service.d/10-unmask-selinux-runtime.conf
run_label_rule() {
    command -v restorecon >/dev/null 2>&1 || return 1
    # There since an earlier install: each change rebuilds the policy store,
    # which takes seconds.
    grep -qs '^\(/var\)\{0,1\}/run/unmask(/[.][*])?[[:space:]].*:httpd_var_run_t:' \
        /etc/selinux/*/contexts/files/file_contexts.local && return 0
    command -v semanage >/dev/null 2>&1 || return 1
    for _lr in '/run/unmask(/.*)?' '/var/run/unmask(/.*)?'; do
        semanage fcontext -a -t httpd_var_run_t "$_lr" 2>/dev/null ||
            semanage fcontext -m -t httpd_var_run_t "$_lr" 2>/dev/null || continue
        return 0
    done
    return 1
}
if [ -z "${UNMASK_SKIP_SETSEBOOL:-}" ] &&
   command -v getenforce >/dev/null 2>&1 &&
   [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then

    if run_label_rule; then
        [ -d /run/unmask ] && restorecon -RF /run/unmask 2>/dev/null || true
        # The rule makes the chcon drop-in of an earlier install redundant:
        # systemd labels the runtime directory from the policy when it
        # creates it.
        if [ -f "$UNMASK_SELINUX_DROPIN" ]; then
            rm -f "$UNMASK_SELINUX_DROPIN"
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        echo "unmask-web-nginx: SELinux fcontext httpd_var_run_t set on /run/unmask (native log socket)"

    elif command -v chcon >/dev/null 2>&1; then
        [ -d /run/unmask ] && chcon -R -t httpd_var_run_t /run/unmask 2>/dev/null || true
        if command -v semanage >/dev/null 2>&1; then
            HAS_SEMANAGE=1
            echo "unmask-web-nginx: SELinux -- semanage takes no rule for /run/unmask; labelled it httpd_var_run_t with chcon"
        else
            HAS_SEMANAGE=""
            echo "unmask-web-nginx: SELinux -- semanage absent; labelled /run/unmask httpd_var_run_t with chcon"
        fi
        # ExecStartPost=+ (run as root) needs systemd 231+.  Older systemd (= RHEL 7)
        # cannot express it, so there the label is applied now but lost on reboot.
        SYSTEMD_VER=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}')
        case "$SYSTEMD_VER" in
        ''|*[!0-9]*) SYSTEMD_VER=0 ;;
        esac
        if [ "$SYSTEMD_VER" -ge 231 ] 2>/dev/null; then
            DROPIN_BODY=$(cat <<'DROPIN'
# Installed by unmask-web-nginx when semanage is unavailable.  systemd recreates
# /run/unmask on every start of the unit (RuntimeDirectory=) with the default
# var_run_t label, which nginx (httpd_t) may not write.  Re-apply the label once
# the daemon has created the socket.  The leading + runs this as root; the unit
# itself is User=unmask.
[Service]
ExecStartPost=+/bin/sh -c 'command -v chcon >/dev/null 2>&1 && chcon -R -t httpd_var_run_t /run/unmask 2>/dev/null || true'
DROPIN
)
            # Written, and systemd told, only when it is not already there as
            # it should be: an upgrade finds it in place and leaves it alone.
            if [ "$(cat "$UNMASK_SELINUX_DROPIN" 2>/dev/null)" != "$DROPIN_BODY" ]; then
                mkdir -p "$(dirname "$UNMASK_SELINUX_DROPIN")"
                printf '%s\n' "$DROPIN_BODY" > "$UNMASK_SELINUX_DROPIN"
                chmod 0644 "$UNMASK_SELINUX_DROPIN"
                systemctl daemon-reload >/dev/null 2>&1 || true
            fi
            if [ -n "$HAS_SEMANAGE" ]; then
                echo "  (a unmask.service drop-in re-applies it on every start)"
            else
                echo "  (a unmask.service drop-in re-applies it on every start.  For the permanent rule instead:"
                echo "   sudo dnf install -y policycoreutils-python-utils && sudo dnf reinstall -y unmask-web-nginx)"
            fi
        else
            echo "  WARNING -- systemd is too old for the drop-in, so the label is lost when the daemon restarts or the host reboots."
            [ -n "$HAS_SEMANAGE" ] ||
                echo "  -> install semanage: sudo yum install -y policycoreutils-python && sudo yum reinstall -y unmask-web-nginx"
        fi

    else
        echo "unmask-web-nginx: WARNING -- SELinux is Enforcing but neither semanage nor chcon is available."
        echo "  nginx cannot write /run/unmask/log.sock, so native mode will record ZERO events."
        echo "  -> install semanage and this package again:"
        echo "     sudo dnf install -y policycoreutils-python-utils && sudo dnf reinstall -y unmask-web-nginx"
    fi
fi

# The reload timer's script kept the time of its last reload in /run/unmask from
# 0.1.53 to 0.1.63: a regular file, which keeps systemd from starting the daemon
# again on a host with SELinux enforcing (rpm/scripts/postinstall.sh).  The
# script this package brings writes nothing there.  The unmask package has
# removed the file already, before it restarted the daemon; the timer may have
# run the old script once more since.
rm -f /run/unmask/.last-nginx-reload 2>/dev/null || true

if command -v nginx >/dev/null 2>&1; then
    # Native mode: after (re)wiring http.inc above, let the picker re-test and
    # fail-safe-disable the unmask wiring if *unmask* (not a pre-existing host
    # error) breaks `nginx -t`, so a bad render never blocks reload/start.  This
    # also covers install order: plugin and web-nginx each run --verify after
    # their own wiring, so whichever lands last leaves the correct state.  No-op
    # in forward-auth mode (no picker shipped).  It ends in 1 when what it
    # leaves on disk is without unmask, and in 3 when it has asked for a restart
    # of nginx on top of that: the module kills the nginx that is running.
    WITHOUT_UNMASK=0
    if [ -f /usr/share/unmask/plugin/place-module.sh ]; then
        sh /usr/share/unmask/plugin/place-module.sh --verify || WITHOUT_UNMASK=$?
    fi
    # What nginx would load now, to hold against READS_BEFORE.  nginx -T is
    # nginx -t with the configuration written out: an answer from it is a test
    # that passed, and the test is run by itself only where there is none.
    READS_AFTER=$(nginx_reads)
    if [ -n "$NGINX_LACKS" ]; then
        echo "unmask-web-nginx: this nginx was built without --with-http_realip_module, which unmask's"
        echo "  include files need (they read \$realip_remote_addr): nothing is wired into it."
        echo "  Build nginx with that option -- every distribution's build has it."
        if [ -f /usr/share/unmask/plugin/place-module.sh ]; then
            echo "  unmask-plugin-nginx wires this package's files back, with its module, when"
            echo "  nginx's service starts the new build."
        else
            echo "  Then install this package again."
        fi
    elif [ -n "$READS_AFTER" ] || nginx_test -t >/dev/null 2>&1; then
        # Do NOT reload/restart nginx here -- touching the running web server is
        # the operator's call (predictable blast radius).  This script wires
        # and validates only; the operator applies it when they choose.
        #
        # And only what there is to apply is named.  These lines used to read
        # "config rendered ... apply when you choose: sudo nginx -s reload
        # (config), or sudo service nginx restart  (REQUIRED to load a new
        # plugin .so)" on every install and upgrade: an upgrade that changed
        # nothing nginx reads, and no module -- most of them -- was told that
        # a restart was required.
        #   - The reload is for what this run changed in what nginx reads
        #     (READS_BEFORE against READS_AFTER).  Where the two cannot be
        #     had, it is named as before.  A run that changed nothing says
        #     that and no more: on a new install the plugin package may have
        #     wired every link a moment earlier, and the nginx that runs has
        #     loaded none of it -- which is that package's line to say.
        #   - Whether nginx needs a restart for the module is the placer's to
        #     say (unmask-plugin-nginx, in the same transaction): a module
        #     file that changed needs one, and an identical one needs nothing.
        #   - What `unmask render-nginx` rendered is the unmask package's to
        #     say, and it does ("To apply" or "Nothing to apply"), further up.
        #     These lines come last, though: while a render waits for its
        #     reload (.reload-needed, which the daemon takes away once nginx
        #     logs under that render), the reload is named here as well.  An
        #     upgrade that needed one ended in "changed nothing nginx reads".
        #   - While the plugin's fail-safe has unmask out of what is on disk,
        #     a reload would take the protection away from an nginx that still
        #     has it.
        if [ "$WITHOUT_UNMASK" != 0 ]; then
            echo "unmask-web-nginx: 'nginx -t' OK, WITHOUT unmask (the fail-safe has it out, see above) -- nginx NOT touched."
            if [ "$WITHOUT_UNMASK" = 3 ]; then
                echo "  → restart nginx now, as said above.  'unmask doctor' names the cause."
            else
                echo "  → 'unmask doctor' names the cause; fix it before nginx is reloaded or restarted."
            fi
        elif [ -n "$READS_BEFORE" ] && [ "$READS_AFTER" = "$READS_BEFORE" ] &&
             [ ! -e /var/lib/unmask/nginx/.reload-needed ]; then
            echo "unmask-web-nginx: 'nginx -t' OK -- this package changed nothing nginx reads; nginx NOT touched."
        else
            echo "unmask-web-nginx: nginx integration in place, 'nginx -t' OK -- nginx NOT reloaded."
            echo "  → apply when you choose:  sudo nginx -s reload"
            if [ -f /usr/share/unmask/plugin/place-module.sh ]; then
                echo "    (a restart instead, where unmask-plugin-nginx says its module file changed)."
            fi
        fi
    else
        echo "unmask-web-nginx: WARNING — 'nginx -t' did NOT pass."
        echo "  → check the conflict (often duplicate 'upstream' or 'server' definitions)."
        if [ "$WITHOUT_UNMASK" != 0 ]; then
            echo "  → run 'sudo nginx -t' to see the error.  unmask is out of nginx as well (see above; 'unmask doctor'"
            echo "    names the cause): fix both before nginx is reloaded or restarted."
        else
            echo "  → run 'sudo nginx -t' to see the error, fix, then 'sudo nginx -s reload'."
        fi
    fi
else
    echo "unmask-web-nginx: no nginx command on this host yet (unmask installs none)."
    echo "  The snippets are wired for a packaged nginx, under $NGINX_INCDIR.  If the nginx"
    echo "  you install is one built from source, install this package again afterwards."
fi

# A self-built nginx reads none of the above until its nginx.conf includes
# unmask's directories: say which line is still missing, on every run that
# finds one missing.
[ "$SELFBUILT_NGINX" = 1 ] && [ -z "$NGINX_LACKS" ] && own_includes_say unmask-web-nginx

# forward-auth was removed in 0.1.62: the daemon answers its check with a pass
# for every request, so a server that still hands its requests to it is served
# unprotected.  0.1.63 stopped shipping its two include files: rpm and apk
# delete them in the upgrade, after this script has run (an edited one stays,
# as .rpmsave on rpm and in place on apk), and dpkg keeps them as obsolete
# conffiles until a purge.  Where they are gone, a configuration that includes them no longer
# loads: the running nginx goes on, and its next reload or restart fails.
# Every install and upgrade that finds forward-auth in nginx's configuration
# names the files -- this output is where an operator who did not read the
# upgrade notes meets the removal -- and says nothing when it finds none.
#
# forward_auth_files: the files nginx reads (nginx_conf_files) with a line,
# comments aside, that includes a file under /etc/unmask/forward-auth/, or that
# is an `auth_request /_unmask/check;` of its own (a copy of the snippet that
# /usr/share/unmask/snippets/ held until 0.1.62).  One path per line.  The two
# files this package shipped until 0.1.62 are not named: the line to change is
# the one that includes them.  Every step ends well (`|| :`), so the scan
# cannot stop the script, even under `sh -e`.
forward_auth_files() {
    _fa_files=$(nginx_conf_files | sort -u | grep -v -e '^/etc/unmask/forward-auth/' -e '^/var/lib/unmask/' || :)
    [ -n "$_fa_files" ] || return 0
    _fa_ifs=$IFS
    IFS='
'
    set -f
    grep -lE "^([^#]*[[:space:];{}])?(include[[:space:]]+[\"']?/etc/unmask/forward-auth/|auth_request[[:space:]]+[\"']?/_unmask/check[\"']?[[:space:]]*;)" $_fa_files 2>/dev/null || :
    set +f
    IFS=$_fa_ifs
}
FA_FILES=$(forward_auth_files)
if [ -n "$FA_FILES" ]; then
    echo ""
    echo "unmask-web-nginx: WARNING -- forward-auth was removed in unmask 0.1.62, and nginx still uses it in:"
    printf '%s\n' "$FA_FILES" | sed 's/^/    /'
    echo "  Every request it checked has been let through unchecked since 0.1.62.  This package no longer"
    echo "  ships /etc/unmask/forward-auth/: once the upgrade has removed it (dpkg keeps it until a purge),"
    echo "  nginx -t fails on the files above, and so does the next reload or restart of nginx."
    echo "  -> take the forward-auth lines out of the files above, move to the nginx module or the gateway"
    echo "     container (https://unmask.sh/install/), then nginx -t and restart nginx.  UPGRADING.md has"
    echo "     the steps."
fi

# setup wizard URL + token hint (= the main package creates .setup-token on first install).
#
# Only while the setup is still to be done -- the token is there until the
# wizard has been completed.  The banner used to come on every upgrade, forty
# lines printed after the unmask package's own output in the same
# transaction, which is where that package puts what the upgrade has to say
# (a schema update left for the operator); and it read the token from the
# pre-0.1.9 path, so a new install never saw it.
TOKEN_FILE=/var/lib/unmask/.setup-token
[ -r "$TOKEN_FILE" ] || TOKEN_FILE=/etc/unmask/.setup-token
if [ ! -r "$TOKEN_FILE" ]; then
    exit 0
fi
host=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo localhost)
echo ""
echo "================================================================"
echo "  unmask — initial setup"
echo "  ================================================================"
echo "  Setup wizard URL:  /unmask/admin/setup/"
if [ -r "$TOKEN_FILE" ]; then
    token=$(cat "$TOKEN_FILE" 2>/dev/null || true)
    if [ -n "$token" ]; then
        echo "  Setup token:       $token"
        echo "  (re-display:        sudo cat $TOKEN_FILE)"
    fi
fi
echo ""
echo "  How to reach the setup wizard:"
echo ""
# The include the banner names is the one that works on this host.  With the
# native module installed (unmask-plugin-nginx, the recommended setup and
# the one the README walks through), the rendered server.inc carries the
# /unmask/ locations and the JA4 wiring; without it there is nothing to
# include yet, and the banner names the package to install -- and, for an
# nginx that cannot load a module, the gateway container.  It named the
# forward-auth include in that place until 0.1.60: forward-auth is on its way
# out (UPGRADING.md), and a new install is no longer sent down it.
#
# With no nginx on the host there is no module to find yet.  The banner then
# goes by the plugin package: where it is installed the module follows the
# nginx, and the native include is the one to name.
BANNER_NATIVE=$NATIVE_PLUGIN
if [ "$HAVE_NGINX" = 0 ]; then
    [ -f /usr/share/unmask/plugin/place-module.sh ] && BANNER_NATIVE=1
    echo "  (No nginx command on this host yet: [1] is for once nginx is installed.)"
    echo ""
elif [ -n "$NGINX_LACKS" ]; then
    [ -f /usr/share/unmask/plugin/place-module.sh ] && BANNER_NATIVE=1
    echo "  (This nginx cannot read unmask's files yet, see above: [1] is for once it is"
    echo "   built --with-http_realip_module.)"
    echo ""
fi
if [ "$BANNER_NATIVE" = 1 ]; then
    echo "  [1] Recommended — add 1 line to your existing nginx vhost"
    if [ "$SELFBUILT_NGINX" = 1 ]; then
        echo "        Edit the server { } block of your site and add:"
    else
        echo "        Edit a server { } block in /etc/nginx/conf.d/ and add:"
    fi
    echo ""
    echo "            include /var/lib/unmask/nginx/server.inc;"
    echo ""
    echo "        then:  sudo nginx -t && sudo nginx -s reload"
    echo "        open:  https://<your-domain>/unmask/admin/setup/"
    PROTECT_INC=/var/lib/unmask/nginx/protect.inc
else
    echo "  [1] Recommended — the native nginx module"
    echo "        Install unmask-plugin-nginx (no ngx_http_unmask_module.so under"
    echo "        ${PLUGIN_MODPATH:-the modules path of nginx}), then add to a server { } block of your site:"
    echo ""
    echo "            include /var/lib/unmask/nginx/server.inc;"
    echo ""
    echo "        then:  sudo nginx -t && sudo nginx -s reload"
    echo "        open:  https://<your-domain>/unmask/admin/setup/"
    echo ""
    echo "        Where this nginx cannot load a module, run the gateway container in"
    echo "        front of it instead: https://unmask.sh/install/#gateway"
    PROTECT_INC=/var/lib/unmask/nginx/protect.inc
fi
echo ""
echo "  [2] Direct port (= dev / lab, or private network)"
echo "        Edit /etc/unmask/config.yml → server.bind: 0.0.0.0   (the port is server.port, 9477)"
_bn_restart=$(service_restart_cmd unmask)
if [ -n "$_bn_restart" ]; then
    echo "        sudo $_bn_restart"
else
    echo "        then restart unmask, the way it was started on this host"
fi
echo "        open:  http://${host}:9477/unmask/admin/setup/"
echo ""
echo "  [3] SSH tunnel (= universal fallback, no nginx setup needed)"
echo "        \$ ssh -L 9477:127.0.0.1:9477 ${host} -N &"
echo "        open:  http://localhost:9477/unmask/admin/setup/"
echo ""
echo "  After setup, add protection: right below server.inc for the whole site, or"
echo "  inside a location { } for that one alone (not the ones inside or beside it):"
echo "        include $PROTECT_INC;  # fires the bot challenge"
echo ""
echo "================================================================"
echo ""

exit 0
