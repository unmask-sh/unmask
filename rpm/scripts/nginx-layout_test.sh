#!/bin/sh
# Test for the nginx-layout block: which nginx is a distribution's (its
# /etc/nginx is wired by the packages) and which is built from source (its
# files are left alone; the operator includes two directories of unmask's).
#
# The block is carried, byte for byte, by every package script that has to
# know -- a script runs alone, and the package that shipped another may be
# gone by then.  This test fails when two copies differ, and runs the
# functions of the block with stand-ins for the two things it asks nginx
# (`nginx -V`, and the configuration as nginx reads it).  No nginx, no root.
#
# POSIX sh, so that it also runs where /bin/sh is dash or busybox:
#   sh rpm/scripts/nginx-layout_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
check() { # <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=\"$2\" got=\"$3\")"; fi
}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

block() { sed -n '/^# >>> nginx-layout >>>$/,/^# <<< nginx-layout <<<$/p' "$1"; }

# ---- 1. one block, the same in every script that carries it ----
CARRIERS="place-module.sh preremove-plugin-nginx.sh postinstall-web-nginx.sh postremove-web-nginx.sh postinstall.sh"
ref=$DIR/place-module.sh
block "$ref" > "$T/ref"
[ -n "$(block "$ref")" ] && pass "the block is there in place-module.sh" || fail "the block is there in place-module.sh"
for f in $CARRIERS; do
    [ "$f" = place-module.sh ] && continue
    if [ -z "$(block "$DIR/$f")" ]; then
        fail "the block is there in $f"
    elif [ "$(block "$DIR/$f")" = "$(block "$ref")" ]; then
        pass "the block is the same in $f"
    else
        fail "the block is the same in $f (diff: $(block "$DIR/$f" | diff - "$T/ref" 2>/dev/null | head -3 | tr '\n' ' '))"
    fi
done
# A script that names unmask's own directories has the block to name them with.
for f in "$DIR"/*.sh; do
    case "$f" in *_test.sh) continue ;; esac
    if grep -q 'OWN_\(MAIN\|HTTP\|SO\|NGINX\)_DIR' "$f" && [ -z "$(block "$f")" ]; then
        fail "$(basename "$f") names unmask's own nginx directories without carrying the block"
    fi
done

# ---- 2. the functions ----
block "$ref" > "$T/layout.sh"
nginx() { :; }
# shellcheck source=/dev/null
. "$T/layout.sh"

v() { _NL_V=$1; }
_nl_nginx_v() { printf '%s\n' "$_NL_V"; }

# nginx_conf_path: as the nginx was built.
v 'nginx version: nginx/1.26.3
built with OpenSSL 3.0.13 30 Jan 2024
configure arguments: --prefix=/etc/nginx --sbin-path=/usr/sbin/nginx --modules-path=/usr/lib64/nginx/modules --conf-path=/etc/nginx/nginx.conf --with-compat'
check "nginx.org's package: its --conf-path" /etc/nginx/nginx.conf "$(nginx_conf_path)"
nginx_is_packaged && r=packaged || r=selfbuilt
check "nginx.org's package is a packaged nginx" packaged "$r"

v "nginx version: nginx/1.22.1
configure arguments: --with-cc-opt='-g -O2 -ffile-prefix-map=/build/nginx-AoTv4W/nginx-1.22.1=. -fstack-protector-strong' --with-ld-opt='-Wl,-z,relro -Wl,-z,now -fPIC' --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --modules-path=/usr/lib/nginx/modules --with-compat"
check "Debian's package (quoted options with spaces ahead of it)" /etc/nginx/nginx.conf "$(nginx_conf_path)"

v 'nginx version: nginx/1.26.3
built with OpenSSL 1.1.1w  11 Sep 2023
configure arguments: --user=www --group=www --prefix=/www/server/nginx --with-openssl=/www/server/nginx/src/openssl --with-http_ssl_module --with-ld-opt=-Wl,-E --with-compat'
check "a hosting panel's build: conf/nginx.conf under its prefix" /www/server/nginx/conf/nginx.conf "$(nginx_conf_path)"
nginx_is_packaged && r=packaged || r=selfbuilt
check "a hosting panel's build is a self-built nginx" selfbuilt "$r"

v 'nginx version: nginx/1.28.3
configure arguments: --with-compat --with-http_ssl_module'
check "built with no prefix at all: nginx's own default" /usr/local/nginx/conf/nginx.conf "$(nginx_conf_path)"

v 'nginx version: nginx/1.28.3
configure arguments: --prefix=/opt/nginx --conf-path=etc/nginx.conf --with-compat'
check "a relative --conf-path is under the prefix" /opt/nginx/etc/nginx.conf "$(nginx_conf_path)"

v 'nginx version: nginx/1.28.3
configure arguments: --prefix=/opt/nginx --conf-path=/etc/nginx/nginx.conf --with-compat'
nginx_is_packaged && r=packaged || r=selfbuilt
check "built from source onto the distributions' path: wired like a packaged one" packaged "$r"

v ''
check "an nginx that answers nothing: the distributions' path" /etc/nginx/nginx.conf "$(nginx_conf_path)"
v 'sh: nginx: Permission denied'
check "an nginx that cannot be asked: the distributions' path" /etc/nginx/nginx.conf "$(nginx_conf_path)"

# No nginx on PATH at all.
(
    unset -f nginx
    PATH=$T/nowhere
    check "no nginx installed: the distributions' path" /etc/nginx/nginx.conf "$(nginx_conf_path)"
    exit "$fails"
); fails=$?

# own_includes_missing: from the configuration as nginx reads it.
v 'configure arguments: --prefix=/www/server/nginx --with-compat'
dump() { _NL_D=$1; }
_nl_nginx_dump() { printf '%s' "$_NL_D"; }
miss() { own_includes_missing | tr '\n' ' ' | sed 's/ $//'; }

dump '# configuration file /www/server/nginx/conf/nginx.conf:
user  www www;
events { }
http {
    include mime.types;
    include /www/server/panel/vhost/nginx/*.conf;
}'
check "neither line is there" "main http" "$(miss)"

dump '# configuration file /www/server/nginx/conf/nginx.conf:
include /usr/share/unmask/nginx/modules-enabled/*.conf;
user  www www;
events { }
http {
    include /www/server/panel/vhost/nginx/*.conf;
}'
check "the module line is there, the http one is not" "http" "$(miss)"

dump '# configuration file /www/server/nginx/conf/nginx.conf:
include /usr/share/unmask/nginx/modules-enabled/*.conf;
http {
    include /www/server/panel/vhost/nginx/*.conf;
}
# configuration file /www/server/panel/vhost/nginx/0.unmask.conf:
include /usr/share/unmask/nginx/conf.d/*.conf;'
check "both are there, the http one in a file of the vhost directory" "" "$(miss)"

dump '    include   "/usr/share/unmask/nginx/modules-enabled/*.conf" ;
http {
	include '"'"'/usr/share/unmask/nginx/conf.d/*.conf'"'"';
}'
check "quoted and spaced otherwise, they are still there" "" "$(miss)"

dump '# include /usr/share/unmask/nginx/modules-enabled/*.conf;
http {
    #include /usr/share/unmask/nginx/conf.d/*.conf;
    include /usr/share/unmask/nginx/conf.d/other.conf;
}'
check "commented out, or another file of the directory: not there" "main http" "$(miss)"

# The configuration does not load (nginx -T prints nothing): the main file.
mkdir -p "$T/p/conf"
printf 'include /usr/share/unmask/nginx/modules-enabled/*.conf;\nhttp {\n}\n' > "$T/p/conf/nginx.conf"
v "configure arguments: --prefix=$T/p --with-compat"
dump ''
check "a configuration that does not load is read from its main file" "http" "$(miss)"

# own_includes_say: the lines, and the file they go into.
v 'configure arguments: --prefix=/www/server/nginx --with-compat'
dump 'http { }'
out=$(own_includes_say unmask-plugin-nginx)
has() { printf '%s\n' "$out" | grep -qF -- "$1" && echo yes || echo no; }
check "says whose nginx it is" yes "$(has 'unmask-plugin-nginx: this nginx was not installed from a package')"
check "names the file" yes "$(has 'Add to /www/server/nginx/conf/nginx.conf, once:')"
check "names the module include, and where" yes "$(has 'include /usr/share/unmask/nginx/modules-enabled/*.conf;     <- as the first line of the file')"
check "names the http include, and where" yes "$(has 'include /usr/share/unmask/nginx/conf.d/*.conf;     <- as the first line inside http { }')"
check "says a reload is what brings them in" yes "$(has 'then  nginx -t  and reload nginx.')"
check "... and a restart what replaces a module nginx has" yes "$(has 'restarted for a new one: a reload keeps the module it has.')"
dump 'include /usr/share/unmask/nginx/modules-enabled/*.conf;
http { }'
out=$(own_includes_say unmask-web-nginx)
check "with the module line there, only the http one is named" "no yes" "$(has 'modules-enabled') $(has 'conf.d/*.conf;     <- as the first line inside http')"
dump 'include /usr/share/unmask/nginx/modules-enabled/*.conf;
http { include /usr/share/unmask/nginx/conf.d/*.conf; }'
check "with both there, nothing is said" "" "$(own_includes_say unmask-plugin-nginx)"

# ---- the group nginx's workers run in (postinstall.sh, which shares the
# daemon's sockets with it) ----
# nginx.conf's `user` first; where the file names none, what the binary was
# configured with -- a self-built nginx often says it there and nowhere else.
eval "$(sed -n '/^nginx_worker_group() {/,/^}/p' "$DIR/postinstall.sh")"
me=$(id -un)
mygrp=$(id -gn)
nginx() { :; }      # there is one to ask (the function asks `command -v nginx`)
printf 'user %s %s;\n' "$me" "$mygrp" > "$T/wg-both.conf"
printf 'user %s;\n' "$me" > "$T/wg-user.conf"
printf 'worker_processes auto;\n' > "$T/wg-none.conf"
v "configure arguments: --prefix=/x --user=no-such-user-unmask --group=no-such-group-unmask"
check "worker group: nginx.conf's user and group" "$mygrp" "$(nginx_worker_group "$T/wg-both.conf")"
check "worker group: a user alone has its own group, not the binary's" "$mygrp" "$(nginx_worker_group "$T/wg-user.conf")"
v "configure arguments: --prefix=/x --user=$me --group=$mygrp"
check "worker group: no user in the file -> the binary's --group" "$mygrp" "$(nginx_worker_group "$T/wg-none.conf")"
v "configure arguments: --prefix=/x --user=$me"
check "worker group: no user in the file -> the group of the binary's --user" "$mygrp" "$(nginx_worker_group "$T/wg-none.conf")"
v "configure arguments: --prefix=/x"
check "worker group: neither says" "" "$(nginx_worker_group "$T/wg-none.conf")"
v "configure arguments: --prefix=/x --user=$me --group=no-such-group-unmask"
check "worker group: a group this host does not have" "" "$(nginx_worker_group "$T/wg-none.conf")"

# ---- nginx_missing: what the nginx was built without ----
# unmask's files read $realip_remote_addr; an nginx configured without the
# realip module has no such variable and gets nothing of unmask to read.
v 'nginx version: nginx/1.22.1
configure arguments: --with-cc-opt=-g --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --with-compat --with-http_ssl_module --with-http_realip_module --with-http_auth_request_module'
check "nginx_missing: a distribution's build lacks nothing" "" "$(nginx_missing)"
v 'nginx version: nginx/1.28.3
configure arguments: --prefix=/usr/local/nginx --with-compat --with-http_ssl_module --with-http_v2_module'
check "nginx_missing: a plain ./configure has no realip module" "realip" "$(nginx_missing)"
v ''
check "nginx_missing: an nginx that answers nothing is not judged" "" "$(nginx_missing)"
v 'sh: nginx: Permission denied'
check "nginx_missing: nor one that cannot be asked" "" "$(nginx_missing)"

# ---- nginx_pid_path: where this nginx keeps its process id ----
mkdir -p "$T/pf"
pid_conf() { printf "$1" > "$T/pf/nginx.conf"; }
v "configure arguments: --prefix=$T/pf --conf-path=$T/pf/nginx.conf --pid-path=/run/built.pid --with-compat"
pid_conf 'user nginx;\npid        /run/nginx.pid;\nevents { }\n'
check "nginx_pid_path: the one nginx.conf names, whatever it was built with" /run/nginx.pid "$(nginx_pid_path)"
pid_conf '#pid /run/old.pid;\nuser nginx; pid "/run/www/nginx.pid" ; # pid /run/new.pid;\n'
check "nginx_pid_path: quoted, on a line with another, and comments that name one" /run/www/nginx.pid "$(nginx_pid_path)"
pid_conf 'pid run/nginx.pid;\n'
check "nginx_pid_path: a relative one is under the prefix" "$T/pf/run/nginx.pid" "$(nginx_pid_path)"
pid_conf 'user nginx;\nevents { }\n'
check "nginx_pid_path: nginx.conf names none: --pid-path" /run/built.pid "$(nginx_pid_path)"
v "configure arguments: --prefix=$T/pf --conf-path=$T/pf/nginx.conf --with-compat"
check "nginx_pid_path: nor was it built with one: nginx's own default" "$T/pf/logs/nginx.pid" "$(nginx_pid_path)"
# Each test of nginx's comes with this question, and the placer tests before
# every start of nginx.
check "nginx_pid_path: asks nginx how it was built once" 1 "$( : > "$T/pf/asked"; _nl_nginx_v() { echo asked >> "$T/pf/asked"; printf '%s\n' "configure arguments: --prefix=$T/pf"; }; nginx_pid_path >/dev/null; grep -c asked "$T/pf/asked")"

# ---- nginx_test: nginx -t and -T, and no pid file left behind ----
# The stand-in does with its pid file what nginx does for a test: it opens it,
# and makes the one that is not there.
PIDF=$T/pf/nginx.pid
pid_conf "pid $PIDF;\\nevents { }\\n"
nginx() { echo "nginx $*"; echo "in its own words" >&2; : >> "$PIDF"; [ -z "$STARTS" ] || echo "$STARTS" > "$PIDF"; return "$NGX_RC"; }
STARTS=""; NGX_RC=0
pid_file() { if [ -L "$PIDF" ]; then echo link; elif [ -s "$PIDF" ]; then cat "$PIDF"; elif [ -e "$PIDF" ]; then echo empty; else echo none; fi; }
said=$(nginx_test -t 2>&1); rc=$?
check "nginx_test: nginx has no pid file, and has none afterwards" none "$(pid_file)"
check "nginx_test: its answer is nginx's" "0 nginx -t in its own words" "$rc $(echo $said)"
NGX_RC=1
said=$(nginx_test -T 2>/dev/null); rc=$?
check "nginx_test: when it fails too" "none 1 nginx -T" "$(pid_file) $rc $said"
NGX_RC=0
echo 4711 > "$PIDF"; nginx_test -t >/dev/null 2>&1
check "nginx_test: a running nginx's pid file stays" 4711 "$(pid_file)"
: > "$PIDF"; nginx_test -t >/dev/null 2>&1
check "nginx_test: an empty one that was there before stays" empty "$(pid_file)"
rm -f "$PIDF"; ln -s "$T/pf/elsewhere" "$PIDF"; nginx_test -t >/dev/null 2>&1
check "nginx_test: a link in its place stays" link "$(pid_file)"
rm -f "$PIDF"; STARTS=4712; nginx_test -t >/dev/null 2>&1
check "nginx_test: the pid file of an nginx started meanwhile stays" 4712 "$(pid_file)"

# The directory of its own that Alpine's nginx has in /run: made by the service
# as it starts.  nginx stops at a pid file it cannot open.
STARTS=""
PIDF=$T/run/nginx/nginx.pid
mkdir -p "$T/run"
pid_conf "pid $PIDF;\nevents { }\n"
nginx() { ( : >> "$PIDF" ) 2>/dev/null || { echo "open() \"$PIDF\" failed (2: No such file or directory)"; return 1; }; [ -z "$STARTS" ] || echo "$STARTS" > "$PIDF"; echo passes; }
run_dir() { if [ -d "$T/run/nginx" ]; then echo there; else echo none; fi; }
check "nginx_test: a pid directory that is nowhere under /run: nginx's own answer" "open() \"$PIDF\" failed (2: No such file or directory) none" "$(nginx_test -t) $(run_dir)"
_NL_RUN_DIR=$T/run
check "nginx_test: one in /run that the service makes: there for the test, and gone after it" "passes none" "$(nginx_test -t) $(run_dir)"
STARTS=4713; nginx_test -t >/dev/null
check "nginx_test: with the pid file of an nginx started meanwhile, it stays" "there 4713" "$(run_dir) $(cat "$PIDF")"
rm -f "$PIDF"; STARTS=""
check "nginx_test: one that was there stays" "passes there" "$(nginx_test -t) $(run_dir)"
nginx() { :; }

# service_restart_cmd: the command a line that asks for a restart names, by
# the host's init system.  Those lines named systemctl on every host: Alpine
# and CentOS 6 have none.  PATH holds only the stand-ins, so what the host
# running this test has does not come into it.
init_host() { # <name> <command>...: a PATH with these commands and no others
    mkdir -p "$T/init/$1"
    _ih=$1; shift
    for _c in "$@"; do printf '#!/bin/sh\n' > "$T/init/$_ih/$_c"; chmod +x "$T/init/$_ih/$_c"; done
}
restart_cmd() { # <name> <systemd run dir> [<service>]
    (PATH="$T/init/$1"; _NL_SYSTEMD_DIR=$2; service_restart_cmd "${3:-nginx}")
}
mkdir -p "$T/run-systemd"
init_host systemd systemctl service
check "restart: systemd running: systemctl" "systemctl restart nginx" "$(restart_cmd systemd "$T/run-systemd")"
check "restart: the service named is the one asked for" "systemctl restart unmask" "$(restart_cmd systemd "$T/run-systemd" unmask)"
check "restart: systemd installed but not what runs the host: service" "service nginx restart" "$(restart_cmd systemd "$T/no-such-dir")"
init_host openrc rc-service
check "restart: OpenRC: rc-service" "rc-service nginx restart" "$(restart_cmd openrc "$T/no-such-dir")"
check "restart: OpenRC, for unmask" "rc-service unmask restart" "$(restart_cmd openrc "$T/no-such-dir" unmask)"
init_host openrc-and-service rc-service service
check "restart: OpenRC with a service command beside it: rc-service" "rc-service nginx restart" "$(restart_cmd openrc-and-service "$T/no-such-dir")"
init_host sysvinit service chkconfig
check "restart: SysVinit: service" "service nginx restart" "$(restart_cmd sysvinit "$T/no-such-dir")"
init_host bare
check "restart: no init system at all: no command is named" "" "$(restart_cmd bare "$T/no-such-dir")"
init_host dir-only service
check "restart: systemd's directory without a systemctl: service" "service nginx restart" "$(restart_cmd dir-only "$T/run-systemd")"
check "restart: the block's own default is systemd's directory" /run/systemd/system "$_NL_SYSTEMD_DIR"
check "nginx_test: the block's own default is /run" 1 "$(block "$DIR/place-module.sh" | grep -cx '_NL_RUN_DIR=/run')"

echo "----"
[ "$fails" -eq 0 ] && echo "nginx-layout_test: all passed" || echo "nginx-layout_test: $fails FAILED"
exit "$fails"
