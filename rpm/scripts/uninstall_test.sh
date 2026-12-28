#!/bin/sh
# Test for removing unmask-plugin-nginx and unmask-web-nginx: what the removal
# takes out of nginx, what it leaves, and what it tells the operator.
#
# The module's load_module is put where nginx.conf says modules are loaded
# from -- a different directory per distribution -- and the removal used to
# look in a fixed list that was not the same list in the two places that kept
# one.  Where the directory was on neither (/etc/nginx/modules, or one of the
# operator's own), removing the package deleted the .so and left the
# 50-mod-unmask.conf that names it: nginx died on dlopen() at its next start.
# So:
#
#   - place, then remove, on each kind of host: nothing of the package's is
#     left in nginx, and nginx.conf is what it was;
#   - with the placer's note of where it put things, and without it (an
#     install from before the note);
#   - only what the package put there goes: a load_module the operator wrote
#     stays, and is named;
#   - the lines of the operator's own server blocks that include unmask's
#     files are named, once, whichever of the two packages goes first -- and
#     `nginx -t` is run and its answer printed.  nginx is never reloaded or
#     restarted from a package script.
#
# The scripts are run for real, against a throwaway root: copies with their
# absolute paths pointed into a temporary directory, and a PATH that holds
# stand-ins for the commands they call.  The stand-in for nginx answers -t the
# way nginx would for the handful of things that matter here: a load_module
# whose file is missing, is for another version of nginx or that comes after a
# block, a directive of the module without the module, an include of a file
# that is not there, a log format or an upstream nobody defined.  No VM, no
# root, no nginx.
#
# POSIX sh throughout, so that it also runs where /bin/sh is dash or busybox:
#   bash rpm/scripts/uninstall_test.sh
#   UNMASK_TEST_SH=/bin/dash sh rpm/scripts/uninstall_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
SH=${UNMASK_TEST_SH:-/bin/sh}
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
check() { # <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=\"$2\" got=\"$3\")"; fi
}

SO=ngx_http_unmask_module.so
CONF=50-mod-unmask.conf
TAG='# unmask-plugin-nginx: auto-added'

# new_root <debian|rhel|alpine|none|late|custom>
# A throwaway root in $T, laid out the way that kind of host's nginx package
# lays it out, with the unmask package's rendered files in place and a site
# of the operator's.
#   debian   include /etc/nginx/modules-enabled/*.conf;
#   rhel     include /usr/share/nginx/modules/*.conf;
#   alpine   include /etc/nginx/modules/*.conf; and http.d inside http {}
#   none     no include ahead of http {} (nginx.org's package): the line goes
#            into nginx.conf itself
#   late     the same, with an include of the operator's between events {} and
#            http {} -- which is too late for a load_module
#   custom   two directories of the operator's own, on no list
new_root() {
    LAYOUT=$1
    T=$(mktemp -d)
    N=$T/etc/nginx
    MP=$T/usr/lib64/nginx/modules
    PLUG=$T/usr/share/unmask/plugin
    RD=$T/var/lib/unmask/nginx
    WIRED=$T/var/lib/unmask/plugin/.wired
    HTTPD=$N/conf.d
    MODDIR=
    case "$LAYOUT" in
        debian) MODDIR=$N/modules-enabled ;;
        rhel)   MODDIR=$T/usr/share/nginx/modules ;;
        alpine) MODDIR=$N/modules; HTTPD=$N/http.d ;;
        custom) MODDIR=$N/dyn-a; mkdir -p "$N/dyn-b" ;;
    esac
    # How the placer wires the module here: a conf in that directory, or a
    # line in nginx.conf itself.
    if [ -n "$MODDIR" ]; then WIRES=conf; else WIRES=line; fi
    mkdir -p "$T/stub" "$T/tools" "$T/pkg" "$N/conf.d" "$HTTPD" "$MP" "$RD" \
             "$T/etc/unmask/forward-auth" "$T/usr/sbin" "$T/usr/share/unmask" "$T/run" "$T/proc/self/ns"
    PIDF=$T/run/nginx.pid
    ln -s 'pid:[4026531836]' "$T/proc/self/ns/pid"
    [ -n "$MODDIR" ] && mkdir -p "$MODDIR"
    : > "$T/calls.log"
    printf 'server:\n  port: 9477\n' > "$T/etc/unmask/config.yml"
    {
        echo "user nginx;"
        echo "pid $PIDF;"
        case "$LAYOUT" in
            alpine) echo "include $MODDIR/*.conf;"; echo "include $N/conf.d/*.conf;" ;;
            custom) echo "include $N/dyn-a/*.conf;"; echo "include $N/dyn-b/*.conf;" ;;
            none|late) ;;
            *)      echo "include $MODDIR/*.conf;" ;;
        esac
        echo "events { }"
        [ "$LAYOUT" = late ] && echo "include $N/tcp.d/*.conf;"
        echo "http {"
        echo "    include $HTTPD/*.conf;"
        echo "}"
    } > "$N/nginx.conf"
    cp "$N/nginx.conf" "$T/nginx.conf.orig"
    if [ "$LAYOUT" = late ]; then
        mkdir -p "$N/tcp.d"
        printf 'stream {\n    server { listen 12345; proxy_pass 127.0.0.1:5432; }\n}\n' > "$N/tcp.d/db.conf"
    fi
    SITE=$HTTPD/site.conf
    site_without_includes

    # ---- the stand-ins ----
    mkstub() { # <name>; the body on stdin
        { printf '#!/bin/sh\nROOT=%s\n' "$T"; cat; } > "$T/stub/$1"
        chmod +x "$T/stub/$1"
    }
    echo 1.26.3 > "$T/nginx-version"
    mkstub nginx <<'STUB'
echo "nginx $*" 2>/dev/null >> "$ROOT/calls.log"
conf=$ROOT/etc/nginx/nginx.conf
ver=$(cat "$ROOT/nginx-version")
says=$ver; [ ! -e "$ROOT/names-no-version" ] || says=""
# What nginx does with its pid file for -t and -T: it opens it, and makes the
# one that is not there.
pid_file() { : >> "$ROOT/run/nginx.pid"; }
case "${1:-}" in
    -v) echo "nginx version: nginx/$says" >&2; exit 0 ;;
    -V) echo "nginx version: nginx/$says" >&2
        echo "built with OpenSSL 3.0.13 30 Jan 2024" >&2
        # --conf-path as every distribution's nginx names it: it is what tells
        # the scripts this is a packaged nginx, whose /etc/nginx they may wire
        # (nginx-layout); without it they take the nginx for a self-built one.
        echo "configure arguments: --prefix=$ROOT/etc/nginx --conf-path=$ROOT/etc/nginx/nginx.conf --modules-path=$ROOT/usr/lib64/nginx/modules --with-compat --with-http_realip_module" >&2
        exit 0 ;;
    -t) ;;
    -T) pid_file; exit 0 ;;
    *)  exit 0 ;;
esac
# nginx -t, for what matters here.  Read nginx.conf and what it includes in
# order, and stop at the first thing nginx would stop at.
loaded=0; module=""; blocks=0; logfmts=" "; upstreams=" "; vars=" "; need_up=""; need_var=""
die() {
    echo "nginx: [emerg] $1" >&2
    echo "nginx: configuration file $conf test failed" >&2
    exit 1
}
stmt() { # <file> <line> <one directive>
    local f="$1" n="$2" s="$3" p m w
    case "$s" in
        "load_module "*)
            [ "$blocks" = 0 ] || die "\"load_module\" directive is specified too late in $f:$n"
            p=$(printf '%s' "${s#load_module }" | tr -d "\"' ")
            [ -e "$p" ] || die "dlopen() \"$p\" failed ($p: cannot open shared object file: No such file or directory) in $f:$n"
            m=$(cat "$p")
            case "$m" in
                "MODULE-FOR-$ver"*) ;;
                MODULE-FOR-*) die "module \"$p\" version ${m#MODULE-FOR-} instead of $ver in $f:$n" ;;
            esac
            case "$p" in *ngx_http_unmask_module*)
                [ "$loaded" = 0 ] || die "module \"ngx_http_unmask_module\" is already loaded in $f:$n"
                loaded=1; module=$m ;;
            esac ;;
        "include "*)
            p=$(printf '%s' "${s#include }" | tr -d "\"' ")
            case "$p" in /*) ;; *) p="$ROOT/etc/nginx/$p" ;; esac
            case "$p" in
                *[*?[]*) for m in $p; do [ -f "$m" ] && read_conf "$m"; done ;;
                *)  [ -f "$p" ] || die "open() \"$p\" failed (2: No such file or directory) in $f:$n"
                    read_conf "$p" ;;
            esac ;;
        unmask_bv_secret*)
            [ "$loaded" = 1 ] || die "unknown directive \"unmask_bv_secret\" in $f:$n" ;;
        unmask_from_the_future*)
            # The next version's module knows it.
            case "$module" in *-NEXT) ;; *) die "unknown directive \"${s%% *}\" in $f:$n" ;; esac ;;
        unmask_*)
            die "unknown directive \"${s%% *}\" in $f:$n" ;;
        "log_format "*) w=${s#log_format }; logfmts="$logfmts${w%% *} " ;;
        "access_log "*) w=${s##* }
            case "$logfmts" in *" $w "*) ;; *) die "unknown log format \"$w\" in $f:$n" ;; esac ;;
        "upstream "*)   w=${s#upstream }; upstreams="$upstreams${w%% *} " ;;
        "proxy_pass http://"*) w=${s#proxy_pass http://}; need_up="$need_up ${w%%[/ ]*}@$f:$n" ;;
        "map "*|"geo "*) w=${s##* }; vars="$vars${w#?} " ;;
        "set "*) case "$s" in *unmask_bv_kind*) need_var="$need_var unmask_bv_kind" ;; esac ;;
    esac
}
read_conf() { # <file>
    local f="$1" n=0 line rest s b d='[{};]'
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        rest=${line%%#*}
        while [ -n "$rest" ]; do
            case "$rest" in
                *$d*) s=${rest%%$d*}; b=${rest#"$s"}; rest=${rest#*$d} ;;
                *)    s=$rest; b=""; rest="" ;;
            esac
            s=${s#"${s%%[![:space:]]*}"}
            s=${s%"${s##*[![:space:]]}"}
            [ -n "$s" ] && stmt "$f" "$n" "$s"
            case "$b" in "{"*) blocks=1 ;; esac
        done
    done < "$f"
}
read_conf "$conf"
for w in $need_up; do
    case "$upstreams" in
        *" ${w%%@*} "*) ;;
        *) die "host not found in upstream \"${w%%@*}\" in ${w#*@}" ;;
    esac
done
for w in $need_var; do
    [ "$loaded" = 1 ] && break
    case "$vars" in *" $w "*) ;; *) die "unknown \"$w\" variable" ;; esac
done
pid_file
echo "nginx: the configuration file $conf syntax is ok" >&2
echo "nginx: configuration file $conf test is successful" >&2
exit 0
STUB
    mkstub ldd <<'STUB'
case "${1:-}" in
    --version) echo "ldd (GNU libc) 2.34" ;;
    *) echo "	libcrypto.so.3 => /lib64/libcrypto.so.3 (0x00007f0000000000)" ;;
esac
STUB
    mkstub systemctl <<'STUB'
echo "systemctl $*" >> "$ROOT/calls.log"
STUB
    mkstub hostname <<'STUB'
echo test-host
STUB
    # The unmask binary, for `render-nginx`: the configuration for the module,
    # or -- while the fail-safe's marker is there -- the one without it, with
    # nothing in what a server block includes when the marker asks for that.  Like
    # the real one it changes no file when it cannot write them all, or cannot
    # run ($T/render-fails: a config.yml it cannot read).
    { printf '#!/bin/sh\nROOT=%s\n' "$T"; cat <<'STUB'
echo "unmask $*" 2>/dev/null >> "$ROOT/calls.log"
d=$ROOT/var/lib/unmask/nginx
case "${1:-}" in
    render-nginx)
        [ ! -e "$ROOT/render-fails" ] || exit 1
        ( echo room > "$ROOT/room" ) 2>/dev/null || exit 1
        if [ -e "$d/.native-failsafe" ]; then
            {
                echo "# NATIVE FAIL-SAFE ACTIVE: rendered without the module"
                echo "log_format unmask_minimal '\$remote_addr';"
                echo "map \$remote_addr \$unmask_bv_kind { default \"\"; }"
            } > "$d/http.inc"
        else
            {
                echo "log_format unmask_minimal '\$remote_addr';"
                echo "unmask_bv_secret                \"0123456789abcdef\";"
                [ -e "$ROOT/render-broken" ] && echo "unmask_from_the_future on;"
            } > "$d/http.inc"
        fi
        if grep '^inert:' "$d/.native-failsafe" >/dev/null 2>&1; then
            echo "# inert" > "$d/server.inc"
            echo "# inert" > "$d/protect.inc"
            exit 0
        fi
        {
            echo "access_log syslog:server=unix:/run/unmask/log.sock unmask_minimal;"
            echo "set \$unmask_kind \$unmask_bv_kind;"
            echo "location ^~ /unmask/ { proxy_pass http://unmask_daemon; }"
            # unmask's own files include each other.
            [ -e "$ROOT/server-includes-protect" ] && echo "include $d/protect.inc;"
        } > "$d/server.inc"
        echo "set \$unmask_protect \$unmask_bv_kind;" > "$d/protect.inc"
        ;;
    try-module)
        # A module for this nginx out of the one before, and the note -- or,
        # with -placed, whether that file is it.  $ROOT/trial-fails: no.
        p=""
        while [ $# -gt 0 ]; do case "$1" in -module) m=$2 ;; -out) o=$2 ;; -placed) p=$2 ;; -note) t=$2 ;; esac; shift; done
        v=$(cat "$ROOT/nginx-version")
        if [ -n "$p" ]; then
            [ "$(cat "$p" "$t" 2>/dev/null)" = "MODULE-FOR-${v}tried with $v" ] || exit 1
            echo "nginx $v works with it (tried before)"
            exit 0
        fi
        [ ! -e "$ROOT/trial-fails" ] || { echo "2026/12/28 07:02:27 try-module: it does not work" >&2; exit 1; }
        printf 'MODULE-FOR-%s' "$v" 2>/dev/null > "$o" && echo "tried with $v" 2>/dev/null > "$t" ||
            { echo "2026/12/28 07:02:27 try-module: write $o: no space left on device" >&2; exit 1; }
        echo "nginx $v works with the module built for nginx $(sed 's/MODULE-FOR-//' "$m") (3 answers checked in 0.1 s)"
        ;;
esac
exit 0
STUB
    } > "$T/usr/sbin/unmask"
    chmod +x "$T/usr/sbin/unmask"
    "$T/usr/sbin/unmask" render-nginx

    # What the scripts need from the system, and nothing else: no real nginx,
    # systemctl or restorecon may be reachable from here.  `sh` is the shell
    # under test, for the scripts that start another.
    for c in awk sed grep cat cp mv rm rmdir mkdir mktemp chmod ln readlink cmp tr cut head tail sort ls dirname basename date dd wc; do
        p=$(command -v "$c") && ln -s "$p" "$T/tools/$c"
    done
    ln -s "$SH" "$T/tools/sh"

    # The scripts, with their absolute paths pointed into the root.  The last
    # line is for the awk program that looks for Alpine's http.d, which spells
    # the path with its slashes escaped.
    TE=$(printf '%s' "$T" | sed 's|[/.]|\\\\&|g')
    {
        for p in /usr/share/nginx /usr/share/unmask /usr/sbin/unmask /var/lib/unmask /etc/nginx \
                 /etc/unmask /etc/systemd/system /run/systemd/system /run/unmask /run/nginx /lib/apk /lib/ld-; do
            printf 's|%s|%s%s|g\n' "$p" "$T" "$p"
        done
        printf 's|\\\\/etc\\\\/nginx\\\\/http\\\\.d\\\\/|%s\\\\/etc\\\\/nginx\\\\/http\\\\.d\\\\/|g\n' "$TE"
        # The processes the placer looks at: none, but what `running` puts there.
        printf 's|^PROC_DIR=/proc$|PROC_DIR=%s/proc|\n' "$T"
        printf 's|^_NL_RUN_DIR=/run$|_NL_RUN_DIR=%s/run|\n' "$T"
    } > "$T/paths.sed"
    for s in place-module.sh postinstall-plugin-nginx-fat.sh postinstall-plugin-nginx.sh \
             preremove-plugin-nginx.sh postinstall-web-nginx.sh postremove-web-nginx.sh; do
        sed -f "$T/paths.sed" "$DIR/$s" > "$T/pkg/$s"
    done
    grep -q "^PROC_DIR=$T/proc\$" "$T/pkg/place-module.sh" \
        || { echo "FATAL: PROC_DIR in place-module.sh changed; this test would look at the host's processes"; exit 2; }
}

# The operator's site: as it is before they add the two includes the README
# names (and after they took them out again), and with them.
site_with_includes() {
    {
        echo "server {"
        echo "    listen 80;"
        echo "    include $RD/server.inc;"
        echo "    location / {"
        echo "        include $RD/protect.inc;"
        echo "    }"
        echo "}"
    } > "$SITE"
}
site_without_includes() { printf 'server {\n    listen 80;\n    location / {\n    }\n}\n' > "$SITE"; }

# run <script> <args...>: a package script, as the package manager calls it.
run() {
    _s=$1; shift
    PATH="$T/stub:$T/tools" "$SH" "$T/pkg/$_s" "$@" > "$T/out" 2>&1
    RC=$?
}
# What each package's install and removal amount to.
plugin_install() {      # the bundle variant: the placer and a module per nginx version
    mkdir -p "$PLUG/openssl3"
    cp "$T/pkg/place-module.sh" "$PLUG/place-module.sh"
    printf 'MODULE-FOR-1.26.3' > "$PLUG/openssl3/ngx_http_unmask_module-1.26.3.so"
    run postinstall-plugin-nginx-fat.sh 1
}
plugin_install_single() {   # the single-nginx variant: one staged module, no placer
    mkdir -p "$PLUG"
    printf 'MODULE-FOR-1.26.3' > "$PLUG/$SO"
    run postinstall-plugin-nginx.sh 1
}
plugin_prerm() { : > "$T/calls.log"; run preremove-plugin-nginx.sh "$@"; }
plugin_files_gone() { rm -rf "$PLUG"; }     # the package manager, after the preremove
web_install() {
    echo "location = /unmask-auth { proxy_pass http://unmask_daemon; }" > "$T/etc/unmask/forward-auth/server.inc"
    echo "auth_request /unmask-auth;" > "$T/etc/unmask/forward-auth/protect.inc"
    run postinstall-web-nginx.sh 1
}
web_postrm() { : > "$T/calls.log"; run postremove-web-nginx.sh "$@"; }
# The packages, then the operator's two lines -- in the order the README has it.
install_all() { plugin_install; web_install; site_with_includes; }

# What nginx itself would say now: "ok", or the error.
ngx_t() {
    if PATH="$T/stub:$T/tools" "$T/stub/nginx" -t > "$T/ngx.out" 2>&1; then echo ok
    else sed -n 's/^nginx: \[emerg\] //p' "$T/ngx.out" | sed "s|$T||g"; fi
}
says()    { grep -cF -- "$1" "$T/out"; }
there()   { if [ -e "$1" ] || [ -L "$1" ]; then echo there; else echo gone; fi; }
# How the module is loaded now: "conf" (the package's file in nginx.conf's
# directory), "line" (the tagged line in nginx.conf itself), "both" or "no".
wired() {
    _w=no
    [ -n "$MODDIR" ] && [ -e "$MODDIR/$CONF" ] && _w=conf
    if grep -q "^load_module .*$TAG" "$N/nginx.conf"; then
        if [ "$_w" = conf ]; then _w=both; else _w=line; fi
    fi
    echo "$_w"
}
# What 0.1.55 left on a host whose awk is busybox's (every Alpine install): the
# directory was not found, so the line is in nginx.conf itself, there is no
# conf, and no note.
line_install() {
    plugin_install
    rm -f "$MODDIR/$CONF" "$WIRED"
    { echo "load_module \"$MP/$SO\";  $TAG, removed on uninstall"; cat "$T/nginx.conf.orig"; } > "$N/nginx.conf"
    cp "$N/nginx.conf" "$T/nginx.conf.line"
}
same()    { if [ "$(cat "$1")" = "$(cat "$2")" ]; then echo same; else echo changed; fi; }
inode()   { ls -i "$1" | awk '{print $1}'; }
# The lines the removal told the operator to take out, as "file:line".
listed()  { sed -n 's/^    \([^ ]*:[0-9][0-9]*\): .*include .*/\1/p' "$T/out" | sed "s|$T||g" | tr '\n' ' ' | sed 's/ $//'; }
touched_nginx() { grep -cE '^nginx -s|^systemctl .*(reload|restart|stop|start).*nginx' "$T/calls.log"; }

# --- place, then remove, on each kind of host ----------------------------------
# The package manager's arguments differ too: rpm 0, dpkg "remove", and apk
# the version (told apart by /lib/apk).
for layout in debian rhel alpine none late; do
    new_root "$layout"
    install_all
    case "$WIRES" in
        line) check "$layout: the load_module line is put into nginx.conf itself" line "$(wired)" ;;
        conf) check "$layout: the load_module conf is put where nginx.conf loads modules from" conf "$(wired)" ;;
    esac
    check "$layout: the module is in nginx's modules path" there "$(there "$MP/$SO")"
    check "$layout: the placer notes where it put the module" 1 "$(grep -cx "so $MP/$SO" "$WIRED")"
    case "$WIRES" in
        line) check "$layout: ...and no conf, having written none" 0 "$(grep -c '^conf ' "$WIRED")" ;;
        conf) check "$layout: ...and the conf" 1 "$(grep -cx "conf $MODDIR/$CONF" "$WIRED")" ;;
    esac
    # Alpine includes conf.d outside the http block and http.d inside it.
    check "$layout: http.inc is linked into nginx's http block" there "$(there "$HTTPD/00-unmask.conf")"
    check "$layout: nginx loads the result" ok "$(ngx_t)"

    case "$layout" in
        debian) plugin_prerm remove ;;
        alpine) mkdir -p "$T/lib/apk"; plugin_prerm 0.1.56-r1 ;;
        *)      plugin_prerm 0 ;;
    esac
    check "$layout: the removal ends well" 0 "$RC"
    check "$layout: the module is gone" gone "$(there "$MP/$SO")"
    check "$layout: nothing loads the module any more" no "$(wired)"
    check "$layout: nginx.conf is what it was before the install" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
    check "$layout: no load_module for the module is left anywhere" 0 "$(grep -rl 'load_module.*ngx_http_unmask_module' "$N" "$T/usr/share" 2>/dev/null | grep -vc "^$PLUG/")"
    check "$layout: the note is gone, and its directory with it" gone "$(there "$T/var/lib/unmask/plugin")"
    check "$layout: the removal says what it removed" 1 "$(says "unmask-plugin-nginx: removed $MP/$SO")"
    # http.inc sets the module's directives: the link that loads it goes with
    # the module, and the operator's own includes are named.
    check "$layout: the link that loads http.inc goes with the module" gone "$(there "$HTTPD/00-unmask.conf")"
    check "$layout: the operator's includes are named, file and line" "${SITE#"$T"}:3 ${SITE#"$T"}:5" "$(listed)"
    check "$layout: ...with what to do about them" 1 "$(says 'Remove these lines before the next nginx reload or restart:')"
    check "$layout: nginx -t was run, and its answer printed" 1 "$(says "unmask-plugin-nginx: WARNING -- 'nginx -t' does NOT pass.")"
    check "$layout: ...the error with it" 1 "$(says 'unknown log format "unmask_minimal"')"
    check "$layout: nginx is neither reloaded nor restarted" 0 "$(touched_nginx)"
    plugin_files_gone
    # The operator does as told: nginx loads again, with unmask-web-nginx
    # still installed.
    site_without_includes
    check "$layout: with those lines out, nginx loads" ok "$(ngx_t)"

    # The rest of the uninstall.  The includes were named by the package
    # that took http.inc away; this one has none left to name.
    [ "$layout" = none ] && rm -f "$T/etc/unmask/forward-auth/server.inc" "$T/etc/unmask/forward-auth/protect.inc"
    case "$layout" in
        debian) web_postrm remove ;;
        alpine) web_postrm 0.1.56-r1 ;;
        *)      web_postrm 0 ;;
    esac
    check "$layout: unmask-web-nginx's links are gone" 0 "$(ls "$N/conf.d" "$HTTPD" | grep -cE '^(00|zz)-unmask')"
    check "$layout: unmask-web-nginx says nginx -t passes" 1 "$(says "unmask-web-nginx: 'nginx -t' passes.")"
    check "$layout: ...and that nginx was not reloaded" 1 "$(says 'nginx was NOT reloaded.')"
    check "$layout: ...which is true" 0 "$(touched_nginx)"
    check "$layout: nginx loads without unmask" ok "$(ngx_t)"
    rm -rf "$T"
done

# --- an upgrade removes nothing -------------------------------------------------
new_root rhel
install_all
plugin_prerm 1
check "rpm upgrade: the old package's preremove leaves the module" there "$(there "$MP/$SO")"
check "rpm upgrade: ...and what loads it" "$WIRES" "$(wired)"
check "rpm upgrade: ...and says nothing" "" "$(cat "$T/out")"
plugin_prerm upgrade 0.1.56-1
check "deb upgrade: what loads the module stays" "$WIRES" "$(wired)"
check "deb upgrade: nothing is said" "" "$(cat "$T/out")"
web_postrm 1
check "rpm upgrade: unmask-web-nginx's postremove leaves the links" there "$(there "$HTTPD/00-unmask-upstream.conf")"
# This used to end every upgrade with "snippet removed.  remember to: sudo
# nginx -s reload", of a snippet that was still there.
check "rpm upgrade: ...and says nothing" "" "$(cat "$T/out")"
web_postrm upgrade 0.1.56-1
check "deb upgrade: unmask-web-nginx's postremove says nothing" "" "$(cat "$T/out")"
check "an upgrade never runs nginx -t from the removal scripts" 0 "$(grep -c '^nginx -t' "$T/calls.log")"
rm -rf "$T"

# --- an install whose line is in nginx.conf, on a host that has a directory -----
# Through 0.1.55 the placer's awk program stopped under busybox awk, so on
# Alpine it found no directory and wrote the line into nginx.conf -- although
# Alpine's nginx.conf includes /etc/nginx/modules/*.conf.  It finds the
# directory now.  An install made before must not get a conf beside its line:
# nginx refuses a module loaded twice.  The line stays where it is.
new_root alpine
line_install
web_install
site_with_includes
check "a line in nginx.conf: nginx loads it" ok "$(ngx_t)"
run postinstall-plugin-nginx-fat.sh 2
check "upgrade over a line in nginx.conf: the line stays, and no conf is put beside it" line "$(wired)"
check "upgrade over a line in nginx.conf: nginx.conf is left as it was" same "$(same "$N/nginx.conf" "$T/nginx.conf.line")"
check "upgrade over a line in nginx.conf: the module is loaded once, and nginx loads" ok "$(ngx_t)"
check "upgrade over a line in nginx.conf: it says the line is there" 1 "$(says "load_module already present in $N/nginx.conf (= idempotent skip)")"
check "upgrade over a line in nginx.conf: the note has the module and no conf" "1 0" "$(grep -cx "so $MP/$SO" "$WIRED") $(grep -c '^conf ' "$WIRED")"
# A conf of the package's beside the line, however it got there: one of the
# two has to go, and it is the conf.
echo "load_module \"$MP/$SO\";  $TAG, removed on uninstall" > "$MODDIR/$CONF"
check "a conf beside the line: nginx refuses the module twice" 'module "ngx_http_unmask_module" is already loaded in /etc/nginx/modules/50-mod-unmask.conf:1' "$(ngx_t)"
run postinstall-plugin-nginx-fat.sh 2
check "a conf beside the line: the next run takes the conf away" line "$(wired)"
check "a conf beside the line: nginx loads again" ok "$(ngx_t)"
# The module moved (the modules path, or its home on a read-only /usr): the
# line follows it.
sed "1s|\"$MP/$SO\"|\"$T/var/lib/unmask/plugin/$SO\"|" "$T/nginx.conf.line" > "$N/nginx.conf"
run postinstall-plugin-nginx-fat.sh 2
check "a line naming another path: brought up to date, still one line and no conf" "line 1" "$(wired) $(grep -c "^load_module \"$MP/$SO\";  $TAG" "$N/nginx.conf")"
mkdir -p "$T/lib/apk"; plugin_prerm 0.1.56-r1
check "removal of an install whose line is in nginx.conf: the line goes" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
check "...and the module" gone "$(there "$MP/$SO")"
site_without_includes
check "...and nginx loads" ok "$(ngx_t)"
rm -rf "$T"

# --- an install from before the note: nginx.conf, then the known directories ---
# /etc/nginx/modules was on neither of the two lists the removal used to go by.
new_root alpine
install_all
rm -f "$WIRED"
plugin_prerm 0
check "no note, a conf in /etc/nginx/modules: found" gone "$(there "$MODDIR/$CONF")"
check "no note: the module is gone" gone "$(there "$MP/$SO")"
site_without_includes
check "no note: nginx loads after the removal" ok "$(ngx_t)"
rm -rf "$T"

new_root none
install_all
rm -f "$WIRED"
plugin_prerm 0
check "no note, no include directory: the line the placer tagged is taken out of nginx.conf" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
check "no note: it says so" 1 "$(says "unmask-plugin-nginx: removed the load_module line from $N/nginx.conf")"
rm -rf "$T"

# --- nginx.conf behind a symlink, and with a mode of its own --------------------
# Where the line goes into nginx.conf itself, the new file used to be built
# beside nginx.conf and renamed onto it.  An nginx.conf that is a symlink (a
# configuration manager's, a panel's: the real file is kept elsewhere) became
# a regular file, and the file it named kept its old content; and a file made
# from nothing was 0644, whatever nginx.conf had been.  Adding the line,
# moving it and taking it out now write the file the link names, with the
# mode it had.
new_root none
mkdir -p "$T/srv/managed"
mv "$N/nginx.conf" "$T/srv/managed/nginx.conf"
chmod 0640 "$T/srv/managed/nginx.conf"
ln -s "$T/srv/managed/nginx.conf" "$N/nginx.conf"
kind_of() { if [ -L "$1" ]; then echo link; elif [ -f "$1" ]; then echo file; else echo none; fi; }
mode_of() { stat -c %a "$1" 2>/dev/null; }
install_all
check "a symlinked nginx.conf: still a symlink once the line is added" link "$(kind_of "$N/nginx.conf")"
check "...the line is in the file it names, once" 1 "$(grep -c 'load_module.*ngx_http_unmask_module' "$T/srv/managed/nginx.conf")"
check "...whose mode is the one it had" 640 "$(mode_of "$T/srv/managed/nginx.conf")"
check "...and nothing is left beside either" "" "$(ls "$N" "$T/srv/managed" | grep -E 'unmask-edit|\.tmp\.|unmask-unwire' | tr '\n' ' ')"
# The module moves (the placer run again after the line was pointed
# elsewhere): the line is rewritten in the same file.
sed 's|load_module "[^"]*"|load_module "/somewhere/else/ngx_http_unmask_module.so"|' "$T/srv/managed/nginx.conf" > "$T/moved" && cat "$T/moved" > "$T/srv/managed/nginx.conf"
run place-module.sh
check "the line's path is put right: still a symlink" link "$(kind_of "$N/nginx.conf")"
check "...one line, and not the stale one" "1 0" "$(grep -c 'load_module.*ngx_http_unmask_module' "$T/srv/managed/nginx.conf") $(grep -c '/somewhere/else/' "$T/srv/managed/nginx.conf")"
check "...mode kept" 640 "$(mode_of "$T/srv/managed/nginx.conf")"
plugin_prerm 0
check "on removal: still a symlink" link "$(kind_of "$N/nginx.conf")"
check "...the file it names is what it was" same "$(same "$T/srv/managed/nginx.conf" "$T/nginx.conf.orig")"
check "...mode kept" 640 "$(mode_of "$T/srv/managed/nginx.conf")"
rm -rf "$T"

# A regular nginx.conf with a mode of its own keeps it too.
new_root none
chmod 0600 "$N/nginx.conf"
install_all
check "a 0600 nginx.conf: the mode is kept when the line is added" "600 1" "$(mode_of "$N/nginx.conf") $(grep -c 'load_module.*ngx_http_unmask_module' "$N/nginx.conf")"
plugin_prerm 0
check "...and when it is taken out" "600 same" "$(mode_of "$N/nginx.conf") $(same "$N/nginx.conf" "$T/nginx.conf.orig")"
rm -rf "$T"

# A directory of the operator's own, on no list: nginx.conf names it.
new_root custom
install_all
check "a directory on no list: the conf is put there" there "$(there "$N/dyn-a/$CONF")"
rm -f "$WIRED"
plugin_prerm 0
check "no note, a directory on no list: found through nginx.conf" gone "$(there "$N/dyn-a/$CONF")"
rm -rf "$T"

# nginx.conf no longer names the directory first (the operator reordered two
# includes): only the note knows where the conf went, and nginx still reads it.
new_root custom
install_all
{ echo "user nginx;"; echo "include $N/dyn-b/*.conf;"; echo "include $N/dyn-a/*.conf;"
  echo "events { }"; echo "http {"; echo "    include $HTTPD/*.conf;"; echo "}"; } > "$N/nginx.conf"
plugin_prerm 0
check "nginx.conf changed since: the conf is found through the note" gone "$(there "$N/dyn-a/$CONF")"
site_without_includes
check "nginx.conf changed since: nginx loads after the removal" ok "$(ngx_t)"
rm -rf "$T"

# The placer, run again on an nginx.conf that has changed since (it runs
# before every start of nginx): the conf goes where it belongs now, and the
# one it had put elsewhere goes, for nginx still reads that one too.
new_root custom
install_all
{ echo "user nginx;"; echo "include $N/dyn-b/*.conf;"; echo "include $N/dyn-a/*.conf;"
  echo "events { }"; echo "http {"; echo "    include $HTTPD/*.conf;"; echo "}"; } > "$N/nginx.conf"
run place-module.sh
check "two includes in another order: one conf, in the first one's directory" "gone there" "$(there "$N/dyn-a/$CONF") $(there "$N/dyn-b/$CONF")"
check "... the module is loaded, once" "there gone ok" "$(there "$MP/$SO") $(there "$RD/.native-failsafe") $(ngx_t)"
rm -rf "$T"
new_root custom
install_all
{ echo "user nginx;"; echo "events { }"; echo "include $N/dyn-a/*.conf;"
  echo "http {"; echo "    include $HTTPD/*.conf;"; echo "}"; } > "$N/nginx.conf"
run place-module.sh
check "the include moved below events: the line is in nginx.conf itself, and the conf goes" "line gone" "$(wired) $(there "$N/dyn-a/$CONF")"
check "... the module is loaded, once" "there gone ok" "$(there "$MP/$SO") $(there "$RD/.native-failsafe") $(ngx_t)"
rm -rf "$T"

# nginx.conf names the same directory by another path, a link to it: the note
# has the old path, and the file at it is the one this run has written.
new_root debian
install_all
ln -s "$MODDIR" "$N/mods"
sed -i "s|$MODDIR/|$N/mods/|" "$N/nginx.conf"
run place-module.sh
check "the include goes through a link now: the conf stays" there "$(there "$MODDIR/$CONF")"
check "... the module is loaded" "gone ok" "$(there "$RD/.native-failsafe") $(ngx_t)"
rm -rf "$T"

# No note and nginx.conf no longer names the directory at all: the known ones.
new_root debian
install_all
rm -f "$WIRED"
sed "/modules-enabled/d" "$T/nginx.conf.orig" > "$N/nginx.conf"
plugin_prerm remove
check "no note, nginx.conf changed since: found in the known directories" gone "$(there "$MODDIR/$CONF")"
rm -rf "$T"

# The note is in the unmask user's tree: it is read as a hint, and a path is
# taken only when it ends in one of the package's two file names.
new_root debian
install_all
mkdir -p "$T/elsewhere"
printf 'keep\n' > "$T/victim.conf"; printf 'keep\n' > "$T/victim.so"
printf 'load_module x;\n' > "$T/elsewhere/$CONF"
{ echo "conf $T/victim.conf"; echo "so $T/victim.so"; echo "conf $T/elsewhere/$CONF"; echo "so relative/$SO"; } >> "$WIRED"
plugin_prerm remove
check "a path in the note that is not one of the package's files is left alone" "there there" "$(there "$T/victim.conf") $(there "$T/victim.so")"
check "a conf of the package's name, wherever the note says it is, goes" gone "$(there "$T/elsewhere/$CONF")"
rm -rf "$T"

# The note is rewritten only when it changed (the placer runs before every
# nginx start), and a link planted at its name is replaced, not written through.
new_root rhel
plugin_install
ino=$(inode "$WIRED")
run postinstall-plugin-nginx-fat.sh 2
check "a second run of the placer leaves the note alone" "$ino" "$(inode "$WIRED")"
printf 'keep\n' > "$T/victim"
rm -f "$WIRED"; ln -s "$T/victim" "$WIRED"
run postinstall-plugin-nginx-fat.sh 2
check "a link planted at the note's name is not written through" keep "$(cat "$T/victim")"
check "...it is replaced by the note" "no 1" "$([ -L "$WIRED" ] && echo yes || echo no) $(grep -cx "so $MP/$SO" "$WIRED")"
rm -rf "$T"

# An upgrade that did not change the module leaves the file where it is and
# says nginx needs nothing for it; one that did says to restart.  A host
# without cmp -- diffutils, which a minimal image leaves out -- compares by
# sha256sum, and gets the same answers.
for cmp_there in yes no; do
    new_root rhel
    if [ "$cmp_there" = no ]; then
        rm -f "$T/tools/cmp"
        ln -s "$(command -v sha256sum)" "$T/tools/sha256sum"
    fi
    plugin_install
    ino=$(inode "$MP/$SO")
    run postinstall-plugin-nginx-fat.sh 2
    check "the same module again (cmp: $cmp_there): the file is left where it is" "$ino" "$(inode "$MP/$SO")"
    check "the same module again (cmp: $cmp_there): said to need nothing, no restart asked" "1 0" "$(says 'module unchanged') $(says 'restart nginx')"
    printf 'MODULE-FOR-1.26.3-NEXT' > "$PLUG/openssl3/ngx_http_unmask_module-1.26.3.so"
    run postinstall-plugin-nginx-fat.sh 2
    check "a new module (cmp: $cmp_there): it replaces the old one" MODULE-FOR-1.26.3-NEXT "$(cat "$MP/$SO")"
    check "a new module (cmp: $cmp_there): said to need a restart" 1 "$(says 'restart nginx (a reload keeps the old module)')"
    rm -rf "$T"
done

# --- only what the package put there goes ---------------------------------------
# A load_module the operator wrote in nginx.conf, naming the modules path (the
# line the documentation once had them add).  The placer leaves it to them, and
# so does the removal -- which takes the file it names.
new_root debian
{ echo "load_module \"$MP/$SO\";"; cat "$T/nginx.conf.orig"; } > "$N/nginx.conf"
cp "$N/nginx.conf" "$T/nginx.conf.operator"
install_all
check "the operator's load_module: the placer adds none of its own" gone "$(there "$MODDIR/$CONF")"
check "the operator's load_module: nginx loads" ok "$(ngx_t)"
plugin_prerm remove
check "the operator's load_module: the module file goes" gone "$(there "$MP/$SO")"
check "the operator's load_module: nginx.conf is not touched" same "$(same "$N/nginx.conf" "$T/nginx.conf.operator")"
check "the operator's load_module: named, file and line" 1 "$(says "    $N/nginx.conf:1: load_module \"$MP/$SO\";")"
check "the operator's load_module: said to be theirs" 1 "$(says 'a load_module for the unmask module that this package did not write')"
check "the operator's load_module: said to name the file that went" 1 "$(says 'It names the module file removed above: nginx does not start until that line is removed too.')"
check "the operator's load_module: nginx -t says the same" 1 "$(says "dlopen() \"$MP/$SO\" failed")"
# No module is left, so http.inc cannot load either: one trap, not two.
check "the operator's load_module: http.inc is unlinked all the same" gone "$(there "$HTTPD/00-unmask.conf")"
check "the operator's load_module: their includes are named" "${SITE#"$T"}:3 ${SITE#"$T"}:5" "$(listed)"
sed '1d' "$T/nginx.conf.operator" > "$N/nginx.conf"; site_without_includes
check "the operator's load_module: with that line and the includes out, nginx loads" ok "$(ngx_t)"
rm -rf "$T"

# A conf of the operator's own, loading a module they built themselves: not
# this package's file, and the module still loads after the removal.
new_root debian
mkdir -p "$T/opt/own"; printf 'OWN-BUILD' > "$T/opt/own/$SO"
echo "load_module $T/opt/own/$SO;" > "$MODDIR/10-own-unmask.conf"
install_all
plugin_prerm remove
check "the operator's own conf: left in place" there "$(there "$MODDIR/10-own-unmask.conf")"
check "the operator's own conf: their module too" there "$(there "$T/opt/own/$SO")"
check "the operator's own conf: the package's copy of the module goes" gone "$(there "$MP/$SO")"
check "the operator's own conf: named" 1 "$(says "    $MODDIR/10-own-unmask.conf:1: load_module $T/opt/own/$SO;")"
check "the operator's own conf: not said to name a file that went" 0 "$(says 'It names the module file removed above')"
check "the operator's own conf: http.inc stays linked, their module loads it" there "$(there "$HTTPD/00-unmask.conf")"
check "the operator's own conf: no line is named for removal" "" "$(listed)"
check "the operator's own conf: nginx -t passes" 1 "$(says "unmask-plugin-nginx: 'nginx -t' passes.")"
rm -rf "$T"

# In nginx.conf, only the line carrying the placer's tag is the package's: a
# commented-out line of the operator's stays, and is not reported.
new_root none
install_all
echo "# load_module modules/$SO;   (the line we had before the package wrote its own)" >> "$N/nginx.conf"
{ cat "$T/nginx.conf.orig"; echo "# load_module modules/$SO;   (the line we had before the package wrote its own)"; } > "$T/nginx.conf.operator"
plugin_prerm 0
check "the tagged line goes, a commented-out load_module of the operator's stays" same "$(same "$N/nginx.conf" "$T/nginx.conf.operator")"
check "...and is not reported as theirs to remove" 0 "$(says 'did not write')"
rm -rf "$T"

# --- a load_module that is commented out loads nothing --------------------------
# The placer steps aside for a line that loads the module already, and the
# fail-safe takes such a line out.  A line behind a # is neither: an earlier
# one the operator kept, one that was switched off, a remark that names the
# module.  Nothing loads the module by it, so unmask's own line is still
# needed -- and it stops no nginx, so it stays where the operator has it.
state()  { echo "$(wired) $(there "$MP/$SO") $(there "$RD/.native-failsafe") $(ngx_t)"; }
ON="gone ok"                    # no fail-safe, and nginx loads the result
new_root rhel
{ echo "#load_module modules/$SO;   # by hand, before the package"; cat "$T/nginx.conf.orig"; } > "$N/nginx.conf"
cp "$N/nginx.conf" "$T/nginx.conf.operator"
install_all
check "commented out in nginx.conf: unmask loads the module by its own conf" "conf there $ON" "$(state)"
run place-module.sh
check "... and at every start of nginx after that" "conf there $ON" "$(state)"
check "... nginx.conf is as the operator has it" same "$(same "$N/nginx.conf" "$T/nginx.conf.operator")"
: > "$T/render-broken"; "$T/usr/sbin/unmask" render-nginx
run place-module.sh --verify
check "... the fail-safe takes unmask's conf out, and leaves the comment" "no same" "$(wired) $(same "$N/nginx.conf" "$T/nginx.conf.operator")"
rm -rf "$T"

new_root debian
echo "  # load_module $MP/$SO;" > "$MODDIR/90-mine.conf"
install_all
check "commented out in a file beside unmask's: unmask's own is written" "conf there $ON" "$(state)"
run place-module.sh
check "... and stays" "conf there $ON" "$(state)"
check "... the operator's file too" "  # load_module $MP/$SO;" "$(cat "$MODDIR/90-mine.conf")"
plugin_prerm remove
check "... which the removal does not report as theirs to remove" 0 "$(says 'did not write')"
rm -rf "$T"

# Where the line goes into nginx.conf itself: unmask's own, commented out.
new_root none
install_all
sed 's|^load_module|#load_module|' "$N/nginx.conf" > "$T/off" && cat "$T/off" > "$N/nginx.conf"
{ echo "load_module \"$MP/$SO\";  $TAG, removed on uninstall"; cat "$T/off"; } > "$T/nginx.conf.expected"
run place-module.sh
check "unmask's own line commented out: it is written again" "line there $ON" "$(state)"
check "... above the one that was switched off" same "$(same "$N/nginx.conf" "$T/nginx.conf.expected")"
run place-module.sh
check "... once" same "$(same "$N/nginx.conf" "$T/nginx.conf.expected")"
# The comment names the module's place, the line that counts another one.
sed "1s|\"$MP/$SO\"|\"/somewhere/else/$SO\"|" "$T/nginx.conf.expected" > "$N/nginx.conf"
run place-module.sh
check "... and brought up to date by itself, whatever the comment names" same "$(same "$N/nginx.conf" "$T/nginx.conf.expected")"
plugin_prerm 0
check "... the removal takes both: they carry the package's tag" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
rm -rf "$T"

# Another module's line, with a remark that names unmask's.
new_root none
printf 'ANOTHER-MODULE' > "$MP/ngx_another_module.so"
{ echo "load_module $MP/ngx_another_module.so;  # unmask adds ngx_http_unmask_module above"; cat "$T/nginx.conf.orig"; } > "$N/nginx.conf"
cp "$N/nginx.conf" "$T/nginx.conf.operator"
install_all
check "another module's line, unmask named behind it: unmask's own line is added" "line there $ON" "$(state)"
{ echo "load_module \"$MP/$SO\";  $TAG, removed on uninstall"; cat "$T/nginx.conf.operator"; } > "$T/nginx.conf.expected"
check "... and the other module's stays where it is" same "$(same "$N/nginx.conf" "$T/nginx.conf.expected")"
: > "$T/render-broken"; "$T/usr/sbin/unmask" render-nginx
run place-module.sh --verify
check "... and the fail-safe takes out that one alone" same "$(same "$N/nginx.conf" "$T/nginx.conf.operator")"
rm -rf "$T"

# The single-nginx variant asks the same.
for where in nginx.conf conf; do
    new_root rhel
    case "$where" in
        nginx.conf) { echo "#load_module modules/$SO;"; cat "$T/nginx.conf.orig"; } > "$N/nginx.conf" ;;
        conf)       echo "#load_module modules/$SO;" > "$MODDIR/90-mine.conf" ;;
    esac
    plugin_install_single
    check "single-nginx variant, a comment in $where: its conf is written" conf "$(wired)"
    rm -rf "$T"
done

# --- the lines named are the ones nginx reads, and the operator's ---------------
new_root debian
install_all
: > "$T/server-includes-protect"; "$T/usr/sbin/unmask" render-nginx
mkdir -p "$N/snippets" "$N/sites-available" "$N/vhosts" "$T/srv/sites"
{ sed '$d' "$N/nginx.conf"                         # everything but the http block's closing brace
  echo "    include vhosts/*.conf;"                 # relative: read against nginx.conf's directory
  echo "    include \"$T/srv/sites/*.conf\" ;"      # quoted, and outside /etc/nginx
  echo "}"; } > "$T/nginx.conf.larger"
cp "$T/nginx.conf.larger" "$N/nginx.conf"
{ echo "server {"; echo "    include $RD/server.inc;"
  echo "    # include $RD/protect.inc;"                              # commented out
  echo "    location / { include snippets/protect.conf; }"           # an include of an include
  echo "}"; } > "$SITE"
echo "include $RD/protect.inc;" > "$N/snippets/protect.conf"
printf 'server {\n\tinclude "%s/server.inc";\n}\n' "$RD" > "$N/vhosts/b.conf"
echo "server { include $RD/server.inc; }" > "$T/srv/sites/c.conf"
echo "server { include $RD/server.inc; }" > "$N/sites-available/disabled"     # nginx never reads it
echo "server { include $RD/server.inc; }" > "$HTTPD/site.conf.bak"            # nor this
check "a larger configuration loads" ok "$(ngx_t)"
plugin_prerm remove
check "named: what nginx reads, wherever it is -- and nothing else" \
      "/etc/nginx/conf.d/site.conf:2 /etc/nginx/snippets/protect.conf:1 /etc/nginx/vhosts/b.conf:2 /srv/sites/c.conf:1" "$(listed)"
check "not named: unmask's own server.inc, which includes protect.inc" 0 "$(grep -c "^    $RD/" "$T/out")"
rm -rf "$T"

# An include of http.inc the operator wrote by hand (the unmask package's
# install output offers it as the alternative to unmask-web-nginx) loads the
# module's directives just as the link does, and is named with the others.
new_root rhel
plugin_install
rm -f "$HTTPD/00-unmask.conf"
{ echo "upstream unmask_daemon { server 127.0.0.1:9477; }"; echo "include $RD/http.inc;"; } > "$HTTPD/00-by-hand.conf"
site_with_includes
check "an include of http.inc by hand loads" ok "$(ngx_t)"
plugin_prerm 0
check "an include of http.inc by hand is named" "/etc/nginx/conf.d/00-by-hand.conf:2 ${SITE#"$T"}:3 ${SITE#"$T"}:5" "$(listed)"
rm -rf "$T"

# --- whichever package goes first names the includes, once ----------------------
# unmask-web-nginx first: it takes the links out of nginx's http block, names
# the includes, and unmask-plugin-nginx after it has none to name again.
new_root rhel
install_all
rm -f "$T/etc/unmask/forward-auth/server.inc" "$T/etc/unmask/forward-auth/protect.inc"     # rpm removed them
web_postrm 0
check "web-nginx first: it names the operator's includes" "${SITE#"$T"}:3 ${SITE#"$T"}:5" "$(listed)"
check "web-nginx first: under its own name" 1 "$(says 'unmask-web-nginx: your nginx configuration still includes files that nginx cannot read without this package.')"
check "web-nginx first: nginx -t does not pass, and it says so" 1 "$(says "unmask-web-nginx: WARNING -- 'nginx -t' does NOT pass.")"
check "web-nginx first: no word about reloading a configuration that does not load" 0 "$(says 'Apply when you choose')"
plugin_prerm 0
check "then the plugin: the module and its conf go" "gone gone" "$(there "$MP/$SO") $(there "$MODDIR/$CONF")"
check "then the plugin: the includes are not named a second time" "" "$(listed)"
check "then the plugin: nginx -t still does not pass, and it says so" 1 "$(says "unmask-plugin-nginx: WARNING -- 'nginx -t' does NOT pass.")"
check "then the plugin: no word about a restart that would fail" 0 "$(says 'Restart it when you choose')"
site_without_includes
check "with the includes out, nginx loads" ok "$(ngx_t)"
rm -rf "$T"

# The plugin first, and everything in order: it says so and names the restart
# -- the command of the host's init system (systemd runs this one).
new_root debian
install_all
site_without_includes
mkdir -p "$T/run/systemd/system"
plugin_prerm remove
check "nothing left behind: nginx -t passes" 1 "$(says "unmask-plugin-nginx: 'nginx -t' passes.")"
check "nothing left behind: the restart is the operator's, and named" 1 "$(says '    sudo systemctl restart nginx')"
check "nothing left behind: no line is named for removal" 0 "$(says 'Remove these lines')"
# dpkg calls the postremove for the remove and again for the purge.
web_postrm remove
check "deb remove: unmask-web-nginx reports" 1 "$(says "unmask-web-nginx: 'nginx -t' passes.")"
check "deb remove: the restart it names is systemd's" 1 "$(says 'removed as well:  sudo systemctl restart nginx)')"
web_postrm purge
check "deb purge after it: nothing is said twice" "" "$(cat "$T/out")"
rm -rf "$T"

# The same removal where systemd does not run the host: OpenRC (Alpine) has
# rc-service, and a container with no init system has nothing to name.
# Those lines named systemctl on every host.
new_root alpine
install_all
site_without_includes
printf '#!/bin/sh\necho "rc-service $*" >> "%s/calls.log"\n' "$T" > "$T/stub/rc-service"
chmod +x "$T/stub/rc-service"
plugin_prerm 0
check "OpenRC: the restart named is rc-service's" "1 0" "$(says '    sudo rc-service nginx restart') $(says 'systemctl')"
web_postrm 0
check "OpenRC: unmask-web-nginx names it too" "1 0" "$(says 'removed as well:  sudo rc-service nginx restart)') $(says 'systemctl')"
check "OpenRC: and nothing was restarted" 0 "$(grep -c '^rc-service' "$T/calls.log")"
rm -rf "$T"
new_root rhel
install_all
site_without_includes
plugin_prerm 0
check "no init system: no command, the way is named" "1 0" "$(says '    the way nginx is started on this host.') $(says 'sudo systemctl')"
web_postrm 0
check "no init system: unmask-web-nginx names no command either" "1 0" "$(says '(a restart instead, if unmask-plugin-nginx was removed as well)') $(says 'sudo systemctl')"
rm -rf "$T"

# The forward-auth snippets are unmask-web-nginx's: it names an include of
# them whether or not the module was ever there, and the plugin never does.
new_root debian
web_install
{ echo "server {"; echo "    include $T/etc/unmask/forward-auth/server.inc;"
  echo "    location / { include $T/etc/unmask/forward-auth/protect.inc; }"; echo "}"; } > "$SITE"
check "forward-auth: the configuration loads" ok "$(ngx_t)"
web_postrm remove
check "forward-auth: the includes are named" "${SITE#"$T"}:2 ${SITE#"$T"}:3" "$(listed)"
check "forward-auth: nginx -t does not pass, and it says so" 1 "$(says "unmask-web-nginx: WARNING -- 'nginx -t' does NOT pass.")"
rm -rf "$T"

# --- the fail-safe takes the module out by the same function --------------------
# A render nginx cannot load: place-module.sh strips the module, and unmask
# renders a configuration that loads without it.  /etc/nginx/modules was not on
# the fail-safe's list either.
new_root alpine
install_all
: > "$T/render-broken"; "$T/usr/sbin/unmask" render-nginx
check "a render nginx cannot load" 'unknown directive "unmask_from_the_future" in /etc/nginx/http.d/00-unmask.conf:3' "$(ngx_t)"
PATH="$T/stub:$T/tools" "$SH" "$PLUG/place-module.sh" --verify > "$T/out" 2>&1
check "fail-safe: the conf is taken out of /etc/nginx/modules" gone "$(there "$MODDIR/$CONF")"
check "fail-safe: the module is taken out" gone "$(there "$MP/$SO")"
check "fail-safe: the note goes with them" gone "$(there "$WIRED")"
check "fail-safe: nginx loads the configuration rendered without the module" ok "$(ngx_t)"
# Removing the package in that state breaks nothing: the http.inc that is
# linked now names none of the module's directives, so it stays, and no line
# is named.
mkdir -p "$T/lib/apk"; plugin_prerm 0.1.56-r1
check "removal under the fail-safe: http.inc stays linked" there "$(there "$HTTPD/00-unmask.conf")"
check "removal under the fail-safe: no line is named" "" "$(listed)"
check "removal under the fail-safe: nginx -t passes" 1 "$(says "unmask-plugin-nginx: 'nginx -t' passes.")"
check "removal under the fail-safe: no restart is asked for, nothing was removed" 0 "$(says 'Restart it when you choose')"
rm -rf "$T"

# The fail-safe runs with nobody at the console, ahead of an nginx start: a
# load_module line in nginx.conf goes whoever wrote it, as before.
new_root debian
{ echo "load_module \"$MP/$SO\";"; cat "$T/nginx.conf.orig"; } > "$N/nginx.conf"
install_all
: > "$T/render-broken"; "$T/usr/sbin/unmask" render-nginx
PATH="$T/stub:$T/tools" "$SH" "$PLUG/place-module.sh" --verify > "$T/out" 2>&1
check "fail-safe: an operator's load_module line in nginx.conf is taken out, so that nginx starts" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
check "fail-safe: nginx loads" ok "$(ngx_t)"
rm -rf "$T"

# --- nginx is upgraded, and the module for it cannot be written -----------------
# The placer runs before every start of nginx for the day nginx was upgraded.
# With the new version's module in the bundle and no room for it -- a full
# disk, which the upgrade itself may have filled -- the run used to end there,
# with the module for the old version in place: the new nginx refuses that one
# and does not start.  It is taken out, as where the bundle has none.
bundle() { printf 'MODULE-FOR-%s' "$1" > "$PLUG/openssl3/ngx_http_unmask_module-$1.so"; }
upgrade_nginx() { echo "$1" > "$T/nginx-version"; }
# Room for a few lines, and none for a module.
no_room_for_a_module() {
    mkstub cp <<'STUB'
case "$*" in *ngx_http_unmask_module*) echo "cp: error writing the module: No space left on device" >&2; exit 1 ;; esac
exec "$ROOT/tools/cp" "$@"
STUB
}
# run_full <script> <args...>: run, on a disk with no room at all.  A file can
# be made there, renamed and removed, and nothing can be written into it: a
# limit of 0 on the size of a file.  A byte that is in a file already can be
# overwritten on such a disk and not under that limit: ROOM=1 allows as much as
# the first block of a file (512 bytes or 1024), for a file that is longer.
run_full() {
    _s=$1; shift
    (
        trap '' XFSZ
        ulimit -f "${ROOM:-0}"
        PATH="$T/stub:$T/tools" "$SH" "$T/pkg/$_s" "$@" 2>&1
        echo "ended with $?"
    ) | cat > "$T/out"
    RC=$(sed -n 's/^ended with //p' "$T/out")
}
directives() { cat "$RD/http.inc" "$RD/server.inc" "$RD/protect.inc" | grep -vc '^#'; }
# What the operator is left with: the configuration for the module ("full"),
# the one without it that still has the admin UI ("degraded"), the same with
# nothing in what a server block includes ("inert"), or none.
conf_is() {
    if grep -q '^unmask_bv_secret' "$RD/http.inc"; then echo full
    elif grep -q 'location ^~ /unmask/' "$RD/server.inc"; then echo degraded
    elif [ "$(directives)" = 0 ]; then echo empty
    elif [ "$(cat "$RD/server.inc" "$RD/protect.inc" | grep -vc '^#')" = 0 ]; then echo inert
    else echo other; fi
}
reason() { sed -n 's/^reason: //p' "$RD/.native-failsafe" 2>/dev/null | sed "s|$T||g"; }
OUT="gone there ok"             # no module, the fail-safe's marker, and nginx starts
for layout in debian none; do
    new_root "$layout"
    install_all
    bundle 1.30.9
    upgrade_nginx 1.30.9
    case "$WIRES" in conf) at=$MODDIR/$CONF:1 ;; line) at=$N/nginx.conf:1 ;; esac
    refused="module \"${MP#"$T"}/$SO\" version 1.26.3 instead of 1.30.9 in ${at#"$T"}"
    check "$layout: nginx, upgraded, refuses the module for the old version" "$refused" "$(ngx_t)"
    no_room_for_a_module
    run postinstall-plugin-nginx-fat.sh 2
    check "$layout: no room for the new module: the old one is taken out, and nginx starts" "no $OUT" "$(state)"
    check "$layout: ... with the configuration without it: the admin UI is reachable" degraded "$(conf_is)"
    check "$layout: ... the marker says what could not be written, and what nginx refused" \
          "the module for nginx 1.30.9 could not be written to ${MP#"$T"} nor /var/lib/unmask/plugin; the one from before does not load: nginx: [emerg] $refused" "$(reason)"
    check "$layout: ... the run says what to do" "1 1" "$(says "ERROR: could not write the module to $MP nor $T/var/lib/unmask/plugin.") $(says "run   sh $PLUG/place-module.sh")"
    check "$layout: ... and the package that there is none" "0 1 0" "$RC $(says 'unmask is NOT in place') $(says 'module in place')"
    run place-module.sh
    check "$layout: ... the same before the next start" "1 no $OUT degraded" "$RC $(state) $(conf_is)"
    rm -f "$T/stub/cp"
    run place-module.sh
    check "$layout: with room again: the module, and the full configuration" "0 $WIRES there $ON full" "$RC $(state) $(conf_is)"
    rm -rf "$T"
done

# No room for a single line.  The render cannot run then either, and the files
# it did not replace are the ones for the module: the site's server block names
# what http.inc defines.
new_root debian
install_all
bundle 1.30.9
upgrade_nginx 1.30.9
run_full place-module.sh
check "a full disk: the old module is taken out, and nginx starts" "1 no $OUT" "$RC $(state)"
check "a full disk: ... nothing of unmask's is in what it reads" "empty 0" "$(conf_is) $(directives)"
check "a full disk: ... http.inc stays linked" there "$(there "$HTTPD/00-unmask.conf")"
check "a full disk: ... and no scratch file is left" "" "$(ls -A "$RD" "$MP" "$T/var/lib/unmask/plugin" | grep -E '\.tmp\.|\.(inc|native-failsafe)\.' | tr '\n' ' ')"
run_full place-module.sh
check "a full disk: ... the same before the next start" "1 no $OUT empty" "$RC $(state) $(conf_is)"
"$T/usr/sbin/unmask" render-nginx
check "with room again, the next render brings the admin UI" "ok degraded" "$(ngx_t) $(conf_is)"
run place-module.sh
check "... and the next start the module, and the full configuration" "0 conf there $ON full" "$RC $(state) $(conf_is)"
rm -rf "$T"

# Where the line that loads the module is in nginx.conf itself, that file cannot
# be written anew without room.  The line stayed, for a module that was gone, and
# nginx did not start.  One byte of it is overwritten instead: a comment.
longer() {      # nginx.conf, longer than what run_full with ROOM=1 can write
    { echo "worker_processes 1;"; cat "$1"; printf '# %01200d\n' 0; } > "$1.longer" && cat "$1.longer" > "$1" && rm -f "$1.longer"
}
new_root none
longer "$N/nginx.conf"
cp -p "$N/nginx.conf" "$T/nginx.conf.orig"
install_all
bundle 1.30.9
upgrade_nginx 1.30.9
no_room_for_a_module
ROOM=1 run_full place-module.sh
check "a full disk, the line in nginx.conf: it is commented out where it stands, and nginx starts" "1 no $OUT" "$RC $(state)"
check "... by one byte" "#oad_module \"$MP/$SO\";  $TAG, removed on uninstall" "$(head -1 "$N/nginx.conf")"
check "... the rest of nginx.conf as it was" same "$(sed 1d "$N/nginx.conf" > "$T/rest"; same "$T/rest" "$T/nginx.conf.orig")"
check "... and no scratch file beside it" "" "$(ls -A "$N" | grep -E 'unmask-|\.tmp\.' | tr '\n' ' ')"
rm -f "$T/stub/cp"
run place-module.sh
check "with room again: the module, its line once, and the full configuration" "0 line there $ON full 1" "$RC $(state) $(conf_is) $(grep -c "$TAG" "$N/nginx.conf")"
site_without_includes
ROOM=1 run_full preremove-plugin-nginx.sh remove
check "the package removed on a full disk: the same" "0 no gone ok" "$RC $(wired) $(there "$MP/$SO") $(ngx_t)"
check "... and it says so" 1 "$(says "commented out the load_module line in $N/nginx.conf (the file could not be written anew)")"
plugin_prerm remove
check "... with room again, a removal takes what is left of the line" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
rm -rf "$T"
# One of the operator's own is theirs on a removal, whatever the disk.
new_root none
longer "$N/nginx.conf"
{ echo "load_module \"$MP/$SO\";"; cat "$N/nginx.conf"; } > "$T/mine" && cat "$T/mine" > "$N/nginx.conf"
cp -p "$N/nginx.conf" "$T/nginx.conf.orig"
install_all
ROOM=1 run_full preremove-plugin-nginx.sh remove
check "a full disk, the operator's own line: a removal leaves it, and names it" "same 1" "$(same "$N/nginx.conf" "$T/nginx.conf.orig") $(grep -c "nginx.conf:1: load_module" "$T/out")"
rm -rf "$T"

# An upgrade to a version that renders a directive the module before it does not
# know, with the web package's script ahead of the plugin's.  Its check took the
# old module out and said that the protection was off -- in an ordinary upgrade
# with nothing wrong, and with a reload meanwhile it would have been.
new_root debian
install_all
printf 'MODULE-FOR-1.26.3-NEXT' > "$PLUG/openssl3/ngx_http_unmask_module-1.26.3.so"
: > "$T/render-broken"; "$T/usr/sbin/unmask" render-nginx
run postinstall-web-nginx.sh configure 0.1.56-1
check "the web package first, the new bundle unpacked: its module is placed" "conf there $ON full MODULE-FOR-1.26.3-NEXT" "$(state) $(conf_is) $(cat "$MP/$SO")"
check "... nothing is taken out on the way" "0 0" "$(says 'protection is OFF') $(says 'fail-safe')"
check "... and the restart for the new module is asked for" 1 "$(says 'The module file changed: restart nginx')"
run postinstall-plugin-nginx-fat.sh configure 0.1.56-1
check "... the plugin's own script finds nothing left to do" "0 conf there $ON full 1" "$RC $(state) $(conf_is) $(says 'module unchanged')"
rm -rf "$T"
# The same with the bundle of the version before (rpm unpacks a package when
# its turn comes): out, and back with the plugin's script.
new_root rhel
install_all
: > "$T/render-broken"; "$T/usr/sbin/unmask" render-nginx
run postinstall-web-nginx.sh 2
check "the web package first, the bundle still the old one: the module goes, and nginx loads" "no $OUT" "$(state)"
printf 'MODULE-FOR-1.26.3-NEXT' > "$PLUG/openssl3/ngx_http_unmask_module-1.26.3.so"
run postinstall-plugin-nginx-fat.sh 2
check "... the plugin's script brings the new one and the full configuration" "0 conf there $ON full" "$RC $(state) $(conf_is)"
rm -rf "$T"

# The placer before a start of nginx where nothing changed: the conf that loads
# the module is right as it is, and is not written.  It was written over in
# place at every start, and left empty where there was no room for the line:
# nginx then stopped at http.inc, whose directives nothing had loaded.
new_root rhel
install_all
ino=$(inode "$MODDIR/$CONF")
run_full place-module.sh
check "a full disk and nothing to do: the module stays, and what loads it" "0 conf there $ON full" "$RC $(state) $(conf_is)"
run place-module.sh
check "... nor is it written where there is room" "$ino" "$(inode "$MODDIR/$CONF")"
# One that does have to change is written beside it first.
echo "load_module /somewhere/else/$SO;  $TAG, removed on uninstall" > "$MODDIR/$CONF"
run_full place-module.sh
check "a conf that names another path, and no room for the right one: said" 1 "$(says "could not bring $MODDIR/$CONF up to date")"
check "... the module is out, for nginx stops at the line that is there" "1 no $OUT" "$RC $(state)"
check "... and nothing is left beside it" "" "$(ls -A "$MODDIR")"
rm -rf "$T"

# A directory the conf cannot be put into, on a host that keeps /usr read-only:
# the line goes into nginx.conf, as where there is no directory.
if [ "$(id -u)" != 0 ]; then
    new_root rhel
    chmod 0555 "$MODDIR"
    install_all
    check "a directory that cannot be written to: the line is put into nginx.conf itself" "line there $ON" "$(state)"
    run place-module.sh
    check "... and is there once after the next start" "line there $ON 1" "$(state) $(grep -c "^load_module .*$TAG" "$N/nginx.conf")"
    chmod 0755 "$MODDIR"
    rm -rf "$T"
fi

# A conf of the operator's that loads the module, in the directory the package's
# own goes into.  The placer leaves the loading to it.  When nginx is upgraded
# to a version there is no module for, that line stops nginx as one in
# nginx.conf does; it stayed there, naming a file that was gone.
new_root rhel
MINE=$MODDIR/90-my-modules.conf
{ echo "# what this host loads"; echo "load_module $MP/$SO;"; echo "load_module $T/opt/geoip.so;"; } > "$MINE"
mkdir -p "$T/opt"; echo 'MODULE-FOR-1.26.3 MODULE-FOR-1.99.0' > "$T/opt/geoip.so"
sed -i 's/^MODULE-FOR-1.26.3 .*/GEOIP/' "$T/opt/geoip.so"
install_all
check "a conf of the operator's loads the module: no other is put beside it" "gone ok" "$(there "$MODDIR/$CONF") $(ngx_t)"
upgrade_nginx 1.99.0
run place-module.sh
check "... nginx is upgraded, and there is no module for it: it starts" "gone there ok" "$(there "$MP/$SO") $(there "$RD/.native-failsafe") $(ngx_t)"
check "... the line is switched off, and the rest of the file is as it was" "# what this host loads|# load_module $MP/$SO;|load_module $T/opt/geoip.so;|" "$(tr '\n' '|' < "$MINE")"
check "... which the run says, naming the line" "1 1" "$(says 'the load_module line in a file of yours') $(says "       $MINE:2")"
bundle 1.99.0
run place-module.sh
check "... a module for it: this package's own conf loads it now" "0 conf there $ON" "$RC $(state)"
check "... the operator's line stays off" 1 "$(grep -c "^# load_module $MP/$SO;" "$MINE")"
rm -rf "$T"

# The same nginx, and a newer build of the module there is no room for: the one
# in place is as good as it was, and stays.
new_root rhel
install_all
printf 'MODULE-FOR-1.26.3-NEXT' > "$PLUG/openssl3/ngx_http_unmask_module-1.26.3.so"
run_full postinstall-plugin-nginx-fat.sh 2
check "no room for a newer build of the module: the one nginx loads stays" "conf there $ON full MODULE-FOR-1.26.3" "$(state) $(conf_is) $(cat "$MP/$SO")"
check "... it says so, and that a module is in place" "1 1 0" "$(says 'The module from before stays in place.') $(says 'module in place') $(says 'unmask is NOT in place')"
rm -rf "$T"

# --- nginx is upgraded to a patch release newer than the package ----------------
# The module of the release before it, tried with this nginx, takes its place
# until the package that has one.
for layout in debian none; do
    new_root "$layout"
    install_all
    upgrade_nginx 1.26.4
    run place-module.sh
    check "$layout: a patch release newer than the package: the module before it, which works, is placed" "0 $WIRES there $ON full MODULE-FOR-1.26.4" "$RC $(state) $(conf_is) $(cat "$MP/$SO")"
    check "$layout: ... which the run says" "1 1" "$(says "no module for nginx 1.26.4 in this package, which is older; there is one for 1.26.3") $(says "nginx 1.26.4 works with the module built for nginx 1.26.3")"
    ino=$(inode "$MP/$SO")
    run_full place-module.sh
    check "$layout: ... the next start, on a full disk: it stays, untouched" "0 $WIRES there $ON full $ino" "$RC $(state) $(conf_is) $(inode "$MP/$SO")"
    check "$layout: ... and nothing is left beside it" "$SO" "$(ls -A "$MP")"
    run postinstall-plugin-nginx-fat.sh 2
    check "$layout: ... the package's own script says that a module is in place" "0 1 0" "$RC $(says 'module in place') $(says 'unmask is NOT in place')"
    # The next one, on a disk that is full: nothing was tried, so nothing goes
    # in.  (Where the line is in nginx.conf, see above: it takes a byte.)
    upgrade_nginx 1.26.5
    if [ "$WIRES" = conf ]; then
        run_full place-module.sh
        check "$layout: another one, and no room to try it: nginx starts without the module" "1 no $OUT" "$RC $(state)"
    fi
    run place-module.sh
    check "$layout: ... with room again: the module, and the full configuration" "0 $WIRES there $ON full MODULE-FOR-1.26.5" "$RC $(state) $(conf_is) $(cat "$MP/$SO")"
    # One that does not work with the module.
    upgrade_nginx 1.26.6
    : > "$T/trial-fails"
    run place-module.sh
    check "$layout: one that does not work with it: nginx starts without the module" "1 no $OUT degraded" "$RC $(state) $(conf_is)"
    check "$layout: ... and the marker says why" "nginx 1.26.6 is newer than this package, and the module built for 1.26.3 could not be placed for it: it does not work" "$(reason)"
    # The package that has the module for it.
    bundle 1.26.6
    run postinstall-plugin-nginx-fat.sh 2
    check "$layout: the package with a module for it: that one" "0 $WIRES there $ON full 1" "$RC $(state) $(conf_is) $(says 'exact match: ngx_http_unmask_module-1.26.6.so')"
    rm -f "$T/trial-fails"
    upgrade_nginx 1.26.7
    run place-module.sh
    echo stray > "$MP/.$SO.trial.99999"
    plugin_prerm remove
    check "$layout: the package goes, and all of it with it" "0 gone gone 0" "$RC $(there "$MP/$SO") $(there "$T/var/lib/unmask/plugin") $(ls -A "$MP" | grep -c .)"
    rm -rf "$T"
done

# The other ends of a run that place nothing, for the same nginx that moved on
# and for the one the module is for.
for why in "the package has no modules for its OpenSSL" "nginx names no version" "musl without gcompat"; do
    for moved in yes no; do
        new_root debian
        install_all
        [ "$moved" = no ] || upgrade_nginx 1.30.9
        case "$why" in
            *modules*) rm -rf "$PLUG/openssl3" ;;
            *version*) : > "$T/names-no-version" ;;
            *gcompat*) mkdir -p "$T/lib"; : > "$T/lib/ld-musl-x86_64.so.1" ;;
        esac
        run place-module.sh
        case "$moved" in
            yes) check "$why, nginx upgraded: the module is taken out, and nginx starts" "1 no $OUT degraded" "$RC $(state) $(conf_is)" ;;
            no)  check "$why, the same nginx: its module stays" "0 conf there $ON full" "$RC $(state) $(conf_is)" ;;
        esac
        rm -rf "$T"
    done
done

# --- the fail-safe where unmask cannot render -----------------------------------
# A config.yml that does not parse: the daemon goes on with the settings it
# has, and nobody knows until a render is needed.  The files for the module
# stayed then, and the fail-safe took http.inc out of nginx -- and server.inc,
# in the site's server block, names http.inc's log format.
new_root rhel
install_all
upgrade_nginx 1.99.0            # no module for this one
: > "$T/render-fails"
run place-module.sh
check "no module and no render: nginx starts" "1 no $OUT empty" "$RC $(state) $(conf_is)"
check "... http.inc stays linked" there "$(there "$HTTPD/00-unmask.conf")"
check "... it says what could not run, and what to run once it can" "1 1" "$(says "'unmask render-nginx' could not run, so the files of") $(says "what is in the way):   sh $PLUG/place-module.sh")"
# The module is there again, the render is not: nginx loads both the module and
# the files without a directive, and nothing but the marker says so.
bundle 1.99.0
run place-module.sh
check "the module back, and still no render: the marker stays, with the reason" "conf there there ok empty 1" \
      "$(state) $(conf_is) $(reason | grep -c "^the configuration could not be rendered again .*run: sh .*/place-module.sh\$")"
rm -f "$T/render-fails"
run place-module.sh
check "... once it can run: the full configuration, and no marker" "0 conf there $ON full" "$RC $(state) $(conf_is)"
rm -rf "$T"

# --- the packages are updated under the fail-safe -------------------------------
# A host whose nginx the bundle has no module for waits for the package that
# has one, and is updated meanwhile.  The configuration without the module is
# read through the same link as the other: unmask-web-nginx's postinstall saw
# no module and took the link out, nginx -t then failed on what server.inc
# names, and the fail-safe went on to files with nothing in them -- the admin
# UI was gone from nginx, and the marker gave that error for the cause.
update() { # <packages, in the order their postinstalls run>
    for _p in $1; do
        case "$_p" in
            plugin) run postinstall-plugin-nginx-fat.sh 2 ;;
            web)    run postinstall-web-nginx.sh 2; cp "$T/out" "$T/out.web" ;;
        esac
    done
}
for setup in "debian:plugin web" "alpine:web plugin"; do
    order=${setup#*:}
    new_root "${setup%%:*}"
    install_all
    upgrade_nginx 1.99.0            # no module for this one
    run place-module.sh
    check "updated under the fail-safe ($order): nginx runs without the module, with the admin UI" "no $OUT degraded" "$(state) $(conf_is)"
    why=$(reason)
    update "$order"
    check "updated under the fail-safe ($order): it still does" "no $OUT degraded" "$(state) $(conf_is)"
    check "... http.inc is still linked" there "$(there "$HTTPD/00-unmask.conf")"
    check "... the marker still gives the cause" "no bundled module for host nginx 1.99.0 same" "$why $([ "$(reason)" = "$why" ] && echo same || echo "$(reason)")"
    check "... the plugin is not said to be missing" 0 "$(grep -cF 'native plugin not installed' "$T/out.web")"
    bundle 1.99.0
    update "$order"
    check "the update that brings the module ($order): in place, with the full configuration" "conf there $ON full" "$(state) $(conf_is)"
    rm -rf "$T"
done

# An earlier version took the link out on such a host: it comes back, with the
# plugin's run alone (nginx's next start) as with the update.
for with in "plugin web" "web plugin" "nginx's start"; do
    new_root rhel
    install_all
    upgrade_nginx 1.99.0
    run place-module.sh
    rm -f "$HTTPD/00-unmask.conf"
    run place-module.sh --verify
    case "$with" in nginx*) run place-module.sh ;; *) update "$with" ;; esac
    check "the link an earlier version took out ($with): back, with the admin UI" "no $OUT degraded there" "$(state) $(conf_is) $(there "$HTTPD/00-unmask.conf")"
    rm -rf "$T"
done

# Installed on an nginx the bundle has no module for: the operator's include
# of server.inc loads, and the admin UI answers.
for order in "plugin web" "web plugin"; do
    new_root rhel
    mkdir -p "$PLUG/openssl3"
    cp "$T/pkg/place-module.sh" "$PLUG/place-module.sh"
    upgrade_nginx 1.99.0
    update "$order"
    site_with_includes
    check "installed where there is no module ($order): server.inc loads, and has the admin UI" "no $OUT degraded" "$(state) $(conf_is)"
    rm -rf "$T"
done

# The plugin removed in that state leaves the link and the marker, so the
# configuration stays the one without the module.  unmask-web-nginx, updated
# after that, leaves them too.
new_root rhel
install_all
upgrade_nginx 1.99.0
run place-module.sh
plugin_prerm 0
plugin_files_gone
update web
check "the plugin removed under the fail-safe, then an update: nginx loads, with the admin UI" "no $OUT degraded" "$(state) $(conf_is)"
rm -rf "$T"

# --- the module in its home on a read-only /usr ---------------------------------
# The placer keeps it under /var/lib/unmask/plugin there.  unmask-web-nginx's
# postinstall looked in nginx's modules path alone, found none, took http.inc
# out, and the fail-safe the module with it.
new_root debian
rm -rf "$MP"; : > "$MP"         # a file in the directory's place: nobody can write there
install_all
check "the module in its other home: nginx loads it" "conf gone there $ON full" "$(wired) $(there "$MP/$SO") $(there "$T/var/lib/unmask/plugin/$SO") $(there "$RD/.native-failsafe") $(ngx_t) $(conf_is)"
update web
check "... and after an update of unmask-web-nginx" "conf there there $ON full" "$(wired) $(there "$T/var/lib/unmask/plugin/$SO") $(there "$HTTPD/00-unmask.conf") $(there "$RD/.native-failsafe") $(ngx_t) $(conf_is)"
rm -rf "$T"

# --- no module, and no fail-safe: http.inc is not linked ------------------------
# http.inc is the one for the module then, and nginx refuses it without.  A
# link goes; a file of the operator's under its name is theirs.
new_root rhel
ln -s "$RD/http.inc" "$HTTPD/00-unmask.conf"
web_install
check "without the plugin: no link to http.inc, nginx loads, and the plugin is named" "gone ok 1" "$(there "$HTTPD/00-unmask.conf") $(ngx_t) $(says 'native plugin not installed -> http.inc left unwired (install unmask-plugin-nginx)')"
echo "# the operator's own" > "$HTTPD/00-unmask.conf"
update web
check "without the plugin: a file of that name stays" "# the operator's own" "$(cat "$HTTPD/00-unmask.conf" 2>/dev/null)"
rm -rf "$T"

# --- nginx's pid file ------------------------------------------------------------
# nginx opens it for a test too, and makes the one that is not there.  With
# nginx stopped, a script that asked `nginx -t` left an empty one, and where
# SELinux is on nginx could not start on it.
packages() { # <word for the checks>: both packages in, updated and out, and the pid file after each
    _w=$1; _want=$2; _got=""
    _pf() { _got="$_got $([ -e "$PIDF" ] && echo "[$(cat "$PIDF")]" || echo none)"; }
    plugin_install; _pf
    web_install; site_with_includes; _pf
    run postinstall-plugin-nginx-fat.sh 2; _pf
    run postinstall-web-nginx.sh 2; _pf
    run place-module.sh; _pf
    plugin_prerm 0; _pf
    site_without_includes; web_postrm 0; _pf
    check "$_w" "$_want" "${_got# }"
}
new_root rhel
packages "nginx is stopped: no script of the packages leaves a pid file" "none none none none none none none"
rm -rf "$T"
# The operator's own load_module: the removal asks nginx what it makes of it.
new_root rhel
echo "load_module $MP/$SO;" > "$MODDIR/90-mine.conf"
install_all
plugin_prerm 0
check "... nor does the removal that names a load_module of the operator's" none "$([ -e "$PIDF" ] && echo there || echo none)"
rm -rf "$T"
new_root rhel
echo 4711 > "$PIDF"
packages "nginx is running: its pid file stays as it is" "[4711] [4711] [4711] [4711] [4711] [4711] [4711]"
rm -rf "$T"

# --- the single-nginx variant: no placer on disk, the same preremove -----------
new_root alpine
plugin_install_single
web_install
site_with_includes
check "single-nginx variant: the conf is put where nginx.conf loads modules from" there "$(there "$MODDIR/$CONF")"
check "single-nginx variant: it keeps the same note" "1 1" "$(grep -cx "so $MP/$SO" "$WIRED") $(grep -cx "conf $MODDIR/$CONF" "$WIRED")"
check "single-nginx variant: nginx loads" ok "$(ngx_t)"
check "single-nginx variant: there is no placer to call" gone "$(there "$PLUG/place-module.sh")"
mkdir -p "$T/lib/apk"; plugin_prerm 0.1.56-r1
check "single-nginx variant: the conf goes" gone "$(there "$MODDIR/$CONF")"
check "single-nginx variant: the module goes" gone "$(there "$MP/$SO")"
check "single-nginx variant: the includes are named" "${SITE#"$T"}:3 ${SITE#"$T"}:5" "$(listed)"
rm -rf "$T"

# It does not edit nginx.conf: with no include ahead of events {}, it says
# where the line goes -- and puts no conf where nginx would refuse it.
new_root late
plugin_install_single
check "single-nginx variant, an include after events: no conf is put there" gone "$(there "$N/tcp.d/$CONF")"
check "single-nginx variant, an include after events: the line to add is named" "1 1" "$(says 'WARNING: could not auto-place load_module') $(says "At the top of $N/nginx.conf")"
rm -rf "$T"

# Over a line the bundle variant once wrote into nginx.conf: it adds no conf
# beside it, and its removal takes the line.
new_root alpine
line_install
plugin_files_gone
plugin_install_single
web_install
check "single-nginx variant over a line in nginx.conf: no conf beside it" line "$(wired)"
check "single-nginx variant over a line in nginx.conf: nginx loads" ok "$(ngx_t)"
mkdir -p "$T/lib/apk"; plugin_prerm 0.1.56-r1
check "single-nginx variant over a line in nginx.conf: the removal takes the line" same "$(same "$N/nginx.conf" "$T/nginx.conf.orig")"
rm -rf "$T"

# --- nginx already removed, and a second run -----------------------------------
# Without nginx the preremove used to stop before removing anything, and the
# conf waited for the next nginx to fail on it.
new_root debian
install_all
rm -f "$T/stub/nginx"
plugin_prerm remove
check "nginx no longer installed: what loaded the module goes all the same" no "$(wired)"
check "nginx no longer installed: the module too (the note has its path)" gone "$(there "$MP/$SO")"
check "nginx no longer installed: the removal ends well" 0 "$RC"
plugin_prerm remove
check "a second run finds nothing to remove" 0 "$(says 'removed')"
check "a second run ends well" 0 "$RC"
rm -rf "$T"

# --- the watches on a self-built nginx go with the package ----------------------
# The placer writes two path units for an nginx built from source
# (place-module-selfbuilt_test.sh).  The one for a build goes first, and what
# it started is stopped: an nginx may be being built right then, and that run
# would place the module again when the build ends.
new_root debian
install_all
mkdir -p "$T/run/systemd/system" "$T/etc/systemd/system"
for w in unmask-nginx-binary unmask-nginx-build; do echo "[Path]" > "$T/etc/systemd/system/$w.path"; done
plugin_prerm remove
check "the watches: the removal ends well" 0 "$RC"
check "the watches: both units are gone" "gone gone" "$(there "$T/etc/systemd/system/unmask-nginx-binary.path") $(there "$T/etc/systemd/system/unmask-nginx-build.path")"
check "the watches: the build's is off, and its run stopped, ahead of the other" \
      "disable --now unmask-nginx-build.path|stop unmask-nginx-build.service|disable --now unmask-nginx-binary.path|" \
      "$(sed -n 's/^systemctl //p' "$T/calls.log" | grep -v '^daemon-reload' | tr '\n' '|')"
check "the watches: both are named" "1 1" "$(says "removed the watch on the nginx binary") $(says "removed the watch for a build of nginx")"
plugin_prerm remove
check "the watches: a second run asks systemd for nothing" 0 "$(grep -c '^systemctl' "$T/calls.log")"
rm -rf "$T"

# --- the placer does not create http.inc through a link ---------------------------
# The rendered files' directory is the unmask user's.  A dangling link left
# at http.inc had the placer -- root, before every nginx start -- create the
# file the link named.
new_root debian
mkdir -p "$RD" "$T/victims"
ln -s "$T/victims/made" "$RD/http.inc"
plugin_install
check "a dangling link at http.inc: the placer does not create its target" no "$([ -e "$T/victims/made" ] && echo yes || echo no)"
check "... http.inc is a file of its own" file "$([ -f "$RD/http.inc" ] && [ ! -L "$RD/http.inc" ] && echo file || echo other)"
check "... readable by nginx" 644 "$(stat -c %a "$RD/http.inc")"
left=""
for f in "$RD"/http.inc.??????; do [ -e "$f" ] && left="$left $f"; done
check "... and nothing temporary is left beside it" "" "$left"
rm -rf "$T"

# --- an update, with nginx running ----------------------------------------------
# An nginx that is running has the module and the configuration of its last
# start loaded, whatever an update leaves on disk.  So while an update has
# left the module out (the fail-safe), nothing asks for the reload or the
# restart that would take the protection away; and for as long as nginx runs
# another module than the file, the restart is asked for, whichever update
# brought that file.

# running <there|deleted|reloaded|without> <file with the bytes it has loaded, or -> [pid namespace] [musl]
# An nginx on this host: how /proc shows the module it has loaded.  "reloaded"
# is what a reload leaves on musl: the one from before, which nginx goes on
# with, and the file there now.
running() {
    _p=$T/proc/4711
    rm -rf "$_p"; mkdir -p "$_p/ns" "$_p/map_files"
    printf 'nginx: master process /usr/sbin/nginx\0' > "$_p/cmdline"
    ln -s "pid:[${3:-4026531836}]" "$_p/ns/pid"
    {
        echo "55d0c0000000-55d0c0020000 r-xp 00000000 fd:00 11    $T/usr/sbin/nginx"
        case "$1" in
            there)   echo "7f0000000000-7f0000020000 r-xp 00000000 fd:00 12    $MP/$SO" ;;
            deleted) echo "7f0000000000-7f0000020000 r-xp 00000000 fd:00 12    $MP/$SO (deleted)" ;;
            reloaded)
                echo "7f0000000000-7f0000020000 r-xp 00000000 fd:00 12    $MP/$SO (deleted)"
                echo "7f0000200000-7f0000220000 r-xp 00000000 fd:00 14    $MP/$SO" ;;
        esac
        [ "${4:-}" != musl ] || echo "7f0000400000-7f0000450000 r-xp 00000000 fd:00 13    /lib/ld-musl-x86_64.so.1"
    } > "$_p/maps"
    [ "$2" = - ] || cp "$2" "$_p/map_files/7f0000000000-7f0000020000"
}
plugin_update() { run postinstall-plugin-nginx-fat.sh 2; }
web_update()    { run postinstall-web-nginx.sh 2; }
marker()        { there "$RD/.native-failsafe"; }
# Nothing that would have the operator reload or restart nginx.
asks() { grep -cE 'nginx -s reload|systemctl (reload|restart) nginx|: restart nginx|a reload applies|needs nothing for it' "$T/out"; }
KEEPS="still has the module loaded and goes on protecting the sites"
DONT="Do NOT reload or restart it before the cause is fixed"

for case in "with the module" "without the module" "in a container" "none"; do
    new_root rhel
    install_all
    running there "$MP/$SO"
    # The new version's configuration is one this nginx refuses.
    : > "$T/render-broken"
    "$T/usr/sbin/unmask" render-nginx
    cp "$MP/$SO" "$T/loaded.so"
    case "$case" in
        "with the module")    keeps=1; running deleted "$T/loaded.so" ;;
        "without the module") keeps=0; running without - ;;
        "in a container")     keeps=0; running deleted "$T/loaded.so" 4026532999 ;;
        none)                 keeps=0; rm -rf "$T/proc/4711" ;;
    esac
    n="a refused update, nginx running: $case:"
    : > "$T/calls.log"
    plugin_update
    check "$n the module is out" "gone there" "$(there "$MP/$SO") $(marker)"
    check "$n the package's script ends well all the same" 0 "$RC"
    check "$n it says that no module was placed, and not that one is in place" "1 0 0" "$(says 'unmask-plugin-nginx: unmask is NOT in place') $(says 'module in place') $(says 'the module was placed')"
    check "$n it asks for no reload and no restart" 0 "$(asks)"
    check "$n it says what the running nginx still does, and what not to do" "$keeps $keeps" "$(says "$KEEPS") $(says "$DONT")"
    run place-module.sh
    check "$n the placer ends in 1" 1 "$RC"
    check "$n ... and says the same" "0 $keeps $keeps" "$(asks) $(says "$KEEPS") $(says "$DONT")"
    run place-module.sh --verify
    check "$n --verify ends in 1" 1 "$RC"
    check "$n ... and says the same" "0 $keeps $keeps" "$(asks) $(says "$KEEPS") $(says "$DONT")"
    web_update
    check "$n unmask-web-nginx: ends well" 0 "$RC"
    check "$n unmask-web-nginx: nginx -t passes, without the module, and it says so" 1 "$(says "'nginx -t' OK, WITHOUT unmask (the fail-safe has it out")"
    check "$n unmask-web-nginx: asks for no reload, and names doctor" "0 1" "$(asks) $(says "'unmask doctor' names the cause")"
    check "$n nginx is neither reloaded nor restarted" 0 "$(touched_nginx)"
    check "$n nginx would start" ok "$(ngx_t)"

    # The cause is fixed: the next update, or the placer run by hand.
    rm -f "$T/render-broken"
    run place-module.sh
    check "$n fixed: the module is back" "0 there gone 1" "$RC $(there "$MP/$SO") $(marker) $(says 'fail-safe cleared')"
    check "$n fixed: nothing warns of a reload any more" "0 0" "$(says "$KEEPS") $(says "$DONT")"
    run place-module.sh --verify
    check "$n fixed: --verify ends in 0" 0 "$RC"
    web_update
    check "$n fixed: unmask-web-nginx has nothing to warn of" "0 0" "$(says 'WITHOUT unmask') $(says 'fail-safe')"
    rm -rf "$T"
done

# The cause is fixed, and `unmask render-nginx` cannot run: the module is back,
# and the configuration on disk is still the one without it.  The same goes
# for that: a reload loads it.
new_root rhel
install_all
: > "$T/render-broken"
"$T/usr/sbin/unmask" render-nginx
cp "$MP/$SO" "$T/loaded.so"
running deleted "$T/loaded.so"
run place-module.sh
rm -f "$T/render-broken"
: > "$T/render-fails"
n="the module back, and no render:"
run place-module.sh
check "$n the placer ends in 1, and nginx is to be left alone" "1 there there 0 1 1" "$RC $(there "$MP/$SO") $(marker) $(asks) $(says "$KEEPS") $(says "$DONT")"
run place-module.sh --verify
check "$n --verify ends in 1, and says the same" "1 0 1 1" "$RC $(asks) $(says "$KEEPS") $(says "$DONT")"
plugin_update
check "$n the package's script ends well, and does not say that a module is in place" "0 1 0 0 0" "$RC $(says 'unmask-plugin-nginx: unmask is NOT in place') $(says 'module in place') $(says 'the module was placed') $(asks)"
web_update
check "$n unmask-web-nginx asks for no reload, and names doctor" "0 0 1" "$RC $(asks) $(says "'unmask doctor' names the cause")"
rm -f "$T/render-fails"
run place-module.sh
check "$n once it can run, unmask is back" "0 gone 0" "$RC $(marker) $(says "$DONT")"
rm -rf "$T"

# musl (Alpine) unmaps nothing at a reload.  The run that takes the module out
# knows that the nginx it finds has it; a later one cannot tell whether nginx
# was reloaded in between, and does not say that the sites are protected.
new_root rhel
install_all
cp "$MP/$SO" "$T/loaded.so"
running deleted "$T/loaded.so" "" musl
: > "$T/render-broken"
"$T/usr/sbin/unmask" render-nginx
n="the module out, nginx on musl:"
MAYBE="Unless nginx was reloaded or restarted since the module was taken out"
run place-module.sh
check "$n the run that takes it out" "1 1 1 0 0" "$RC $(says "$KEEPS") $(says "$DONT") $(says "$MAYBE") $(asks)"
for how in "" --verify; do
    run place-module.sh $how
    check "$n a later run (${how:-plain})" "1 0 1 1 0" "$RC $(says "$KEEPS") $(says "$DONT") $(says "$MAYBE") $(asks)"
done
running without - "" musl
run place-module.sh
check "$n nginx was restarted: nothing to say about it" "1 0 0 0" "$RC $(says "$KEEPS") $(says "$DONT") $(says "$MAYBE")"
rm -rf "$T"

# The module file the update brought two versions ago, or last week: nginx has
# been reloaded since and never restarted, and runs the one from before.
DUE="An earlier update changed the module file, and nginx has not been restarted since:"
new_root rhel
install_all
echo "THE MODULE FROM BEFORE" > "$T/before.so"
for case in "another module" "one that cannot be read" "the same module, placed again" "the file as it is" \
            "another module, after a reload on musl" "the same module, after a reload on musl" "another module beside the same one" \
            "another module, in a container" "no nginx"; do
    due=0
    case "$case" in
        "another module")                 due=1; running deleted "$T/before.so" ;;
        "one that cannot be read")        due=1; running deleted - ;;
        "the same module, placed again")  running deleted "$MP/$SO" ;;
        "the file as it is")              running there "$MP/$SO" ;;
        "another module, after a reload on musl") due=1; running reloaded "$T/before.so" "" musl ;;
        "the same module, after a reload on musl") running reloaded "$MP/$SO" "" musl ;;
        "another module beside the same one") # which of them was first does not show
            due=1; running reloaded "$MP/$SO" "" musl
            sed "s|^7f0000200000.*|& (deleted)|" "$T/proc/4711/maps" > "$T/maps"; mv "$T/maps" "$T/proc/4711/maps"
            cp "$T/before.so" "$T/proc/4711/map_files/7f0000200000-7f0000220000" ;;
        "another module, in a container") running deleted "$T/before.so" 4026532999 ;;
        "no nginx")                       rm -rf "$T/proc/4711" ;;
    esac
    n="an update that leaves the module as it is, nginx running $case:"
    plugin_update
    check "$n in place" "0 1 1" "$RC $(says "module unchanged ($MP/$SO) -- left in place") $(says 'unmask-plugin-nginx: module in place')"
    check "$n the restart that is still to do" "$due $due" "$(says "$DUE") $(says 'restart nginx (a reload keeps the old module)')"
    check "$n ... or that there is none" "$((1 - due)) $((1 - due))" "$(says 'nginx does not need a restart for it') $(says 'nginx needs nothing for it')"
done
# An update that changes the file says so itself, and once.
running there "$MP/$SO"
printf 'ANOTHER-MODULE-FOR-1.26.3' > "$PLUG/openssl3/ngx_http_unmask_module-1.26.3.so"
plugin_update
check "an update that changes the module: the restart is for that" "1 0" "$(says 'The module file changed: restart nginx (a reload keeps the old module)') $(says "$DUE")"
rm -rf "$T"

# --- one implementation, in the files that need it ------------------------------
# A package script runs alone, so what several of them share is carried by
# each; these fail when the copies drift apart.
block() { sed -n "/^# >>> $2 >>>\$/,/^# <<< $2 <<<\$/p" "$DIR/$1"; }
for pair in "unwire place-module.sh preremove-plugin-nginx.sh" "leftover preremove-plugin-nginx.sh postremove-web-nginx.sh" \
            "leftover postremove-web-nginx.sh postinstall-web-nginx.sh"; do
    set -- $pair
    a=$(block "$2" "$1"); b=$(block "$3" "$1")
    if [ -n "$a" ] && [ "$(printf '%s\n' "$a" | wc -l)" -gt 20 ]; then pass "the $1 block is there in $2"; else fail "the $1 block is there in $2"; fi
    if [ "$a" = "$b" ]; then pass "the $1 block is the same in $2 and $3"
    else fail "the $1 block is the same in $2 and $3 (copy it from one to the other)"; fi
done
# The single-nginx postinstall writes the note the shared block reads, and the
# conf under the name it removes.
state=$(sed -n 's/^WIRED_STATE=//p' "$DIR/place-module.sh")
check "the single-nginx postinstall keeps its note where the removal reads it" "$state" "$(sed -n 's/^WIRED_STATE=//p' "$DIR/postinstall-plugin-nginx.sh")"
conf=$(sed -n 's/^LOAD_CONF=//p' "$DIR/place-module.sh")
check "the single-nginx postinstall names its conf as the removal does" 1 "$(grep -c "DROP=\"\$INCLUDE_DIR/$conf\"" "$DIR/postinstall-plugin-nginx.sh")"
live=$(sed -n 's/^LOAD_LIVE=//p' "$DIR/place-module.sh")
check "the single-nginx postinstall tells a line that loads the module as the placer does" "there $live" "${live:+there} $(sed -n 's/^LOAD_LIVE=//p' "$DIR/postinstall-plugin-nginx.sh")"

echo
if [ "$fails" -gt 0 ]; then
    echo "uninstall_test: $fails FAILED"
    exit 1
fi
echo "uninstall_test: all passed"
