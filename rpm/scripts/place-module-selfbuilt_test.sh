#!/bin/sh
# Test for place-module.sh on an nginx built from source: by hand under a
# prefix, or by a hosting panel.  Its nginx.conf is somewhere else, it names
# no modules path, and the file is its builder's -- so the placer writes
# nothing of that nginx's.  It keeps the module and the conf that loads it in
# directories of unmask's own, and says which include lines to add.
#
#   - placed for such an nginx: the module and its loader in unmask's own
#     directories, http.inc linked into unmask's own http directory, the two
#     include lines named -- and nginx.conf, the prefix and /etc/nginx as
#     they were;
#   - with the two lines there: nothing more is asked for;
#   - an nginx that does not take the module (built without --with-compat):
#     refused before anything is wired, in words, and nothing is left behind;
#   - a fork that names an nginx version: not placed;
#   - no module for its version: the module is taken out, the operator's
#     lines and file stay;
#   - it runs on another OpenSSL than before: the module built for that one
#     takes the place of the one that was there, though nginx -t passes with
#     it; and where there are no modules for it, that one is taken out;
#   - a patch release newer than the plugin: the module of the one before,
#     once it passed a trial with this nginx -- and none when it did not;
#   - a load_module the operator wrote: theirs, no second one beside it;
#   - the nginx is built again (a panel installs another build and tests its
#     configuration before it starts anything): the watch's run takes the
#     module out and has the include files rendered with nothing in them,
#     whatever nginx.conf comes back loads, and the ordinary run puts the
#     module and the full configuration back once the lines are there;
#   - the nginx is updated (the panel builds the new one beside it and tests
#     that with the configuration in use before it replaces the binary): the
#     second watch has the module out for as long as the build lasts, and
#     puts it back when it is over -- for the new nginx, or for the one from
#     before when the build came to nothing.  Not for a build the module
#     could not be placed for: the panel's test stops that update;
#   - an http include that comes after the sites: rendered inert rather than
#     an nginx that does not start;
#   - nothing written into a closed pipe where SIGPIPE is ignored;
#   - in all of them: one run at a time, by a lock that no command it runs is
#     given and that no other user can take.
#
# The script is run for real against a throwaway root: a copy with its
# absolute paths pointed into a temporary directory, and stand-ins for nginx,
# ldd and unmask on PATH.  No nginx, no root.  POSIX sh:
#   sh rpm/scripts/place-module-selfbuilt_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
SH=${UNMASK_TEST_SH:-/bin/sh}
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=\"$2\" got=\"$3\")"; fi; }
SO=ngx_http_unmask_module.so
# The stand-ins write here when they are given descriptor 9, the lock's.
exec 9>&-
GIVEN=$(mktemp); export GIVEN

new_root() {
    T=$(mktemp -d)
    PREFIX=$T/www/server/nginx
    OWN=$T/usr/share/unmask/nginx
    BUNDLE=$T/usr/share/unmask/plugin/openssl3
    mkdir -p "$T/stub" "$PREFIX/conf" "$PREFIX/sbin" "$BUNDLE" "$T/var/lib/unmask/nginx" "$T/site"
    # A systemd is there (the watch on the binary is written), and /run for the lock.
    mkdir -p "$T/run/systemd/system" "$T/etc/systemd/system"
    echo "MODULE-1.26.3" > "$BUNDLE/ngx_http_unmask_module-1.26.3.so"
    echo 'unmask_bv_secret "x";' > "$T/var/lib/unmask/nginx/http.inc"
    echo nginx > "$T/kind"          # nginx | fork
    echo yes > "$T/compat"          # yes | no
    {
        echo "user  www www;"
        echo "stream {"
        echo "    include $T/site/tcp/*.conf;"     # the first include of a panel's nginx.conf: not a place for modules
        echo "}"
        echo "events { }"
        echo "http"
        echo "    {"
        echo "        include mime.types;"
        echo "        include $T/site/*.conf;"
        echo "    }"
    } > "$PREFIX/conf/nginx.conf"
    cp "$PREFIX/conf/nginx.conf" "$T/nginx.conf.orig"
    # nginx: built under a prefix, no --conf-path, no --modules-path.
    { printf '#!/bin/sh\nROOT=%s\nPREFIX=%s\n' "$T" "$PREFIX"; cat <<'STUB'
echo "nginx $*" >> "$ROOT/calls.log"
( : >&9 ) 2>/dev/null && echo "nginx $*" >> "$GIVEN"
[ "${1:-}" != -v ] || { flock -n "$ROOT/run/unmask-place-module.lock" true && echo free || echo held; } > "$ROOT/lock-seen"
V=${NGINX_STUB_VERSION:-$(cat "$ROOT/version" 2>/dev/null || echo 1.26.3)}
case "${1:-}" in
    -v) [ "$(cat "$ROOT/kind")" = fork ] && echo "Tengine version: Tengine/3.1.0" >&2
        echo "nginx version: nginx/$V" >&2; exit 0 ;;
    -V) echo "nginx version: nginx/$V" >&2
        echo "built with OpenSSL 1.1.1w  11 Sep 2023" >&2
        compat=""; [ "$(cat "$ROOT/compat")" = yes ] && compat=" --with-compat"
        realip=" --with-http_realip_module"; [ -f "$ROOT/no-realip" ] && realip=""
        echo "configure arguments: --user=www --group=www --prefix=$PREFIX --with-http_ssl_module$realip$compat" >&2
        exit 0 ;;
    -T) mkdir -p "$PREFIX/logs"; : >> "$PREFIX/logs/nginx.pid"      # as nginx does, for -t as well
        cat "$PREFIX/conf/nginx.conf"
        for f in "$ROOT"/site/*.conf; do [ -f "$f" ] && { echo "# configuration file $f:"; cat "$f"; }; done
        # A long configuration: what reads it must read all of it.
        [ -f "$ROOT/long-dump" ] && { i=0; while [ $i -lt 4000 ]; do echo "    # a line of some site, number $i, long enough to fill a pipe before its reader is done"; i=$((i+1)); done; }
        exit 0 ;;
    -t) ;;
    *)  exit 0 ;;
esac
# nginx -t.  With -c: the placer asking whether this nginx takes the module.
conf=$PREFIX/conf/nginx.conf
asked=""
while [ $# -gt 0 ]; do [ "$1" = -c ] && { conf=$2; asked=1; }; shift; done
OWN=$ROOT/usr/share/unmask/nginx
fail() { echo "nginx: [emerg] $1" >&2; echo "nginx: configuration file $conf test failed" >&2; exit 1; }
if [ -n "$asked" ]; then
    [ -s "$conf" ] || fail "no \"events\" section in configuration"
    if grep -q '^load_module' "$conf" 2>/dev/null && [ "$(cat "$ROOT/compat")" != yes ]; then
        so=$(sed -n 's/^load_module "\(.*\)";.*/\1/p' "$conf" | head -1)
        fail "module \"$so\" is not binary compatible in $conf:1"
    fi
    echo "nginx: configuration file $conf test is successful" >&2
    exit 0
fi
mkdir -p "$PREFIX/logs"; : >> "$PREFIX/logs/nginx.pid"
# The configuration itself.  An error of the operator's own ($ROOT/broken)
# comes first: it is in no file of unmask's.
[ ! -f "$ROOT/broken" ] || fail "unknown directive \"bogus\" in $ROOT/site/shop.conf:1"
# What else stops a real nginx there:
#   - a loader it reads for a module this build does not take, or one built
#     for another version of nginx;
#   - http.inc as rendered for the module, read without the module loaded;
#   - a server block that includes unmask's server.inc (a protected site:
#     $ROOT/site-uses-unmask) with anything in it, while http.inc -- which
#     defines what it names -- is not read ahead of the sites.
all=$(cat "$conf" "$ROOT"/site/*.conf 2>/dev/null)
loaded=no
if printf '%s\n' "$all" | grep -q "^include $OWN/modules-enabled/\*\.conf;" && [ -f "$OWN/modules-enabled/50-mod-unmask.conf" ]; then
    so_v=$(sed -n "s/^MODULE-//p" "$OWN/modules/ngx_http_unmask_module.so" 2>/dev/null)
    if [ "$so_v" != "$V" ]; then
        n() { echo "$1" | awk -F. '{ printf "%d%03d%03d", $1, $2, $3 }'; }
        fail "module \"$OWN/modules/ngx_http_unmask_module.so\" version $(n "$so_v") instead of $(n "$V") in $OWN/modules-enabled/50-mod-unmask.conf:1"
    fi
    [ "$(cat "$ROOT/compat")" = yes ] || fail "module \"$OWN/modules/ngx_http_unmask_module.so\" is not binary compatible in $OWN/modules-enabled/50-mod-unmask.conf:1"
    loaded=yes
fi
printf '%s\n' "$all" | grep -q '^load_module .*ngx_http_unmask_module' && loaded=yes
http=no
printf '%s\n' "$all" | grep -q "^include $OWN/conf\.d/\*\.conf;" && http=yes
rendered=$(cat "$ROOT/rendered" 2>/dev/null || echo full)
[ -s "$ROOT/var/lib/unmask/nginx/http.inc" ] || rendered=inert      # emptied by the placer: it names nothing
if [ "$http" = yes ] && [ "$rendered" = full ] && [ "$loaded" = no ]; then
    fail "unknown directive \"unmask_bv_secret\" in $OWN/conf.d/00-unmask.conf:46"
fi
if [ -f "$ROOT/site-uses-unmask" ] && [ "$rendered" != inert ]; then
    if [ "$http" = no ] || [ -f "$ROOT/http-after-sites" ]; then
        fail "unknown log format \"unmask_minimal\" in $ROOT/var/lib/unmask/nginx/server.inc:39"
    fi
fi
echo "nginx: configuration file $conf test is successful" >&2
exit 0
STUB
    } > "$T/stub/nginx"
    # Names no libcrypto (its OpenSSL is built in), or what $ROOT/ldd says.
    printf '#!/bin/sh\ncase "${1:-}" in --version) echo "ldd (GNU libc) 2.36" ;; *) cat %s/ldd 2>/dev/null ;; esac\n' "$T" > "$T/stub/ldd"
    # unmask render-nginx: what it would write follows the marker, as the
    # real render does -- full, without the module, or with nothing in the
    # files a server includes.  unmask try-module: a module for this nginx,
    # and the note, or what $ROOT/trial-fails says is wrong; of one that is
    # not to be made (no -out), whether it is for this nginx.
    { printf '#!/bin/sh\nROOT=%s\n' "$T"; cat <<'STUB'
echo "unmask $*" >> "$ROOT/calls.log"
( : >&9 ) 2>/dev/null && echo "unmask $*" >> "$GIVEN"
if [ "${1:-}" = try-module ]; then
    p=""; o=""; once=""
    while [ $# -gt 0 ]; do case "$1" in -nginx) n=$2 ;; -module) m=$2 ;; -out) o=$2 ;; -placed) p=$2 ;; -note) t=$2 ;; -once) once=1 ;; esac; shift; done
    v=$("$n" -v 2>&1 | sed 's|.*nginx/||')
    was=$(cat "$m")
    if [ -n "$p" ]; then
        [ "$(cat "$p") $(cat "$t" 2>/dev/null)" = "MODULE-$v nginx: $v" ] || { echo "2026/12/28 07:02:27 try-module: $p is another module" >&2; exit 1; }
        echo "nginx $v works with the module built for nginx ${was#MODULE-} (tried 2026-12-28 07:02 UTC)"
        exit 0
    fi
    if [ -n "$once" ] && was_said=$(sed -n 's/^failed: //p' "$t" 2>/dev/null) && [ -n "$was_said" ]; then
        echo "2026/12/28 07:02:27 try-module: $was_said" >&2; exit 1
    fi
    if [ -f "$ROOT/trial-fails" ]; then
        echo "tried" >> "$ROOT/trials"
        [ -z "$o" ] || echo "failed: $(cat "$ROOT/trial-fails")" > "$t"
        echo "2026/12/28 07:02:27 try-module: $(cat "$ROOT/trial-fails")" >&2; exit 1
    fi
    if [ -z "$o" ]; then
        [ "$was" = "MODULE-$v" ] || { echo "2026/12/28 07:02:27 try-module: it is for another nginx" >&2; exit 1; }
        echo "nginx $v works with this module (3 answers checked in 0.1 s)"
        exit 0
    fi
    echo "MODULE-$v" > "$o" || exit 1
    echo "nginx: $v" > "$t"
    echo "nginx $v works with the module built for nginx ${was#MODULE-} (3 answers checked in 0.1 s)"
    exit 0
fi
[ "${1:-}" = render-nginx ] || exit 0
m=$ROOT/var/lib/unmask/nginx/.native-failsafe
[ -f "$ROOT/render-fails" ] && exit 1      # no database to read the settings from
if [ ! -e "$m" ]; then echo full
elif grep -q '^inert:' "$m"; then echo inert
else echo degraded
fi > "$ROOT/rendered"
[ "$(cat "$ROOT/rendered")" = full ] && echo 'unmask_bv_secret "x";' > "$ROOT/var/lib/unmask/nginx/http.inc" ||
    echo "# without the module" > "$ROOT/var/lib/unmask/nginx/http.inc"
exit 0
STUB
    } > "$T/stub/unmask"
    printf '#!/bin/sh\necho "systemctl $*" >> %s/calls.log\n( : >&9 ) 2>/dev/null && echo "systemctl $*" >> "$GIVEN"\nexit 0\n' "$T" > "$T/stub/systemctl"
    chmod +x "$T"/stub/*
    # The script asks `command -v nginx` whether there is one.  The copy asks
    # for this name instead -- a link to the stand-in, as a panel's
    # /usr/bin/nginx is one -- so that "the nginx is gone" is this root's to
    # say, whatever the host running the test has installed.
    ln -s nginx "$T/stub/unmask-test-nginx"
    : > "$T/calls.log"
    # The system has libcrypto.so.3 and no libcrypto.so.1.1, like every current
    # distribution: the placer looks in the usual directories.
    mkdir -p "$T/usr/lib64" && : > "$T/usr/lib64/libcrypto.so.3"
    mkdir -p "$T/proc"
    sed -e "s|/usr/share/unmask|$T/usr/share/unmask|g" \
        -e "s|/var/lib/unmask|$T/var/lib/unmask|g" \
        -e "s|/usr/sbin/unmask|$T/stub/unmask|g" \
        -e "s|/etc/nginx|$T/etc/nginx|g" \
        -e "s|/etc/systemd/system|$T/etc/systemd/system|g" \
        -e "s|/run/systemd/system|$T/run/systemd/system|g" \
        -e "s|/run/unmask-place-module.lock|$T/run/unmask-place-module.lock|g" \
        -e "s|command -v nginx|command -v unmask-test-nginx|g" \
        -e "s|^PROC_DIR=/proc\$|PROC_DIR=$T/proc|" \
        -e "s|^BUILD_POLL=1 |BUILD_POLL=0.2 |" \
        -e "s|^BUILD_WAIT_MAX=3600 |BUILD_WAIT_MAX=${BUILD_LOOKS:-600} |" \
        -e "s|:/usr/local/sbin:/usr/local/bin|:$T/usr/local/sbin:$T/usr/local/bin|" \
        -e "s|/lib/ld-|$T/lib/ld-|g" \
        -e "s|for d in /lib64 /usr/lib64 /lib /usr/lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do|for d in $T/usr/lib64; do|" \
        "$DIR/place-module.sh" > "$T/place-module.sh"
    grep -q "for d in $T/usr/lib64; do" "$T/place-module.sh" \
        || { echo "FATAL: the list of library directories in place-module.sh changed; this test would read the host's"; exit 2; }
    grep -q "^PROC_DIR=$T/proc\$" "$T/place-module.sh" && grep -q "^BUILD_POLL=0.2 " "$T/place-module.sh" \
        || { echo "FATAL: PROC_DIR or BUILD_POLL in place-module.sh changed; this test would look at the host's processes"; exit 2; }
}
place() { PATH="$T/stub:$PATH" "$SH" "$T/place-module.sh" "$@" > "$T/out" 2> "$T/err"; }
out_has() { cat "$T/out" "$T/err" | grep -qF -- "$1" && echo yes || echo no; }
conf_same() { cmp -s "$PREFIX/conf/nginx.conf" "$1" && echo same || echo changed; }
under_prefix() { find "$PREFIX" -type f | sed "s|$PREFIX/||" | sort | tr '\n' ' ' | sed 's/ $//'; }
MARKER_REL=var/lib/unmask/nginx/.native-failsafe
marker() { if [ ! -e "$T/$MARKER_REL" ]; then echo none; elif grep -q '^inert:' "$T/$MARKER_REL"; then echo inert; else echo degraded; fi; }
marker_says() { grep -qF -- "$1" "$T/$MARKER_REL" 2>/dev/null && echo yes || echo no; }
rendered() { cat "$T/rendered" 2>/dev/null || echo full; }
renders() { grep -c '^unmask render-nginx' "$T/calls.log"; }
is_there() { [ -e "$1" ] && echo present || echo absent; }
nginx_t() { PATH="$T/stub:$PATH" nginx -t >/dev/null 2>&1 && echo passes || echo fails; }
WATCH_REL=etc/systemd/system/unmask-nginx-binary.path
BUILD_WATCH_REL=etc/systemd/system/unmask-nginx-build.path
NOTE_REL=var/lib/unmask/plugin/.nginx-includes
LOCK_REL=run/unmask-place-module.lock
note() { cat "$T/$NOTE_REL" 2>/dev/null || echo none; }
systemctls() { grep '^systemctl ' "$T/calls.log" | sed 's/^systemctl //' | tr '\n' '|'; }

# --- 1. placed, with nothing of that nginx's written ---
new_root
place; rc=$?
check "1 the placer succeeds" 0 "$rc"
check "1 it takes the nginx for a self-built one" yes "$(out_has "an nginx built from source (configuration: $PREFIX/conf/nginx.conf)")"
check "1 the module of the family the system can load (3), for a static 1.1.1w" "MODULE-1.26.3" "$(cat "$OWN/modules/$SO" 2>/dev/null)"
check "1 its loader is in unmask's own directory" "load_module \"$OWN/modules/$SO\";" "$(sed 's/;.*/;/' "$OWN/modules-enabled/50-mod-unmask.conf" 2>/dev/null)"
check "1 http.inc is linked into unmask's own http directory" "$T/var/lib/unmask/nginx/http.inc" "$(readlink "$OWN/conf.d/00-unmask.conf" 2>/dev/null)"
check "1 the note of where things went names both" "so $OWN/modules/$SO|conf $OWN/modules-enabled/50-mod-unmask.conf|" "$(tr '\n' '|' < "$T/var/lib/unmask/plugin/.wired")"
check "1 nginx.conf is as it was" same "$(conf_same "$T/nginx.conf.orig")"
check "1 nothing was added under the prefix, by nginx's own tests either" "conf/nginx.conf" "$(under_prefix)"
check "1 the stream block's include directory got no loader" absent "$([ -e "$T/site/tcp/50-mod-unmask.conf" ] && echo present || echo absent)"
check "1 no /etc/nginx was made" absent "$([ -e "$T/etc/nginx" ] && echo present || echo absent)"
check "1 the module include is named, and where" yes "$(out_has "include $OWN/modules-enabled/*.conf;     <- as the first line of the file")"
check "1 the http include is named, and where" yes "$(out_has "include $OWN/conf.d/*.conf;     <- as the first line inside http { }")"
check "1 the watch names this nginx's binary" "PathChanged=$T/stub/nginx" "$(grep '^PathChanged=' "$T/$WATCH_REL" 2>/dev/null)"
check "1 the watch starts the shipped service" "Unit=unmask-nginx-binary.service" "$(grep '^Unit=' "$T/$WATCH_REL" 2>/dev/null)"
check "1 a second watch names the first object file of a build under its prefix" "PathChanged=$PREFIX/src/objs/src/core/nginx.o" "$(grep '^PathChanged=' "$T/$BUILD_WATCH_REL" 2>/dev/null)"
check "1 and starts the service shipped for it" "Unit=unmask-nginx-build.service" "$(grep '^Unit=' "$T/$BUILD_WATCH_REL" 2>/dev/null)"
check "1 the watches are switched on, without waiting on anything" "daemon-reload|enable unmask-nginx-binary.path|--no-block restart unmask-nginx-binary.path|enable unmask-nginx-build.path|--no-block restart unmask-nginx-build.path|" "$(systemctls)"
check "1 it says what happens when this nginx is built again" yes "$(out_has "takes its module out the moment the binary changes")"
check "1 the run holds the lock, and it is one that only root can open" "held 600" "$(cat "$T/lock-seen") $(stat -c %a "$T/$LOCK_REL")"
chmod 644 "$T/$LOCK_REL"
place; rc=$?
check "1 one that others can open is closed to them" "0 held 600" "$rc $(cat "$T/lock-seen") $(stat -c %a "$T/$LOCK_REL")"
check "1 the build the module is in place for is noted" "$T/stub/nginx" "$(sed 's/^[0-9a-f]*  //' "$T/var/lib/unmask/plugin/.nginx-binary" 2>/dev/null)"
check "1 no marker: nothing was taken out" none "$(marker)"
check "1 what the configuration lacks is noted for doctor" "missing: main http" "$(note)"

# --- 2. the operator has added the two lines ---
{ echo "include $OWN/modules-enabled/*.conf;"; cat "$T/nginx.conf.orig"; } > "$PREFIX/conf/nginx.conf"
echo "include $OWN/conf.d/*.conf;" > "$T/site/0.unmask.conf"
cp "$PREFIX/conf/nginx.conf" "$T/nginx.conf.wired"
: > "$T/calls.log"
place; rc=$?
check "2 the placer succeeds" 0 "$rc"
check "2 the watch is as it was: systemd is not asked again" "" "$(systemctls)"
check "2 the module is found unchanged" yes "$(out_has "module unchanged")"
check "2 nothing more is asked for" no "$(out_has "was not installed from a package")"
check "2 nginx.conf is as the operator left it" same "$(conf_same "$T/nginx.conf.wired")"
check "2 the watches, unchanged, are not written again" "no no" "$(out_has "watch on") $(out_has "watch for a build")"
check "2 the note for doctor says both lines are there" ok "$(note)"

# --- 3. the same nginx built without --with-compat ---
echo no > "$T/compat"
place; rc=$?
check "3 the placer refuses" 1 "$rc"
check "3 it says what nginx said" yes "$(out_has "is not binary compatible")"
check "3 it names --with-compat" yes "$(out_has "configured --with-compat")"
check "3 the loader is gone" absent "$([ -e "$OWN/modules-enabled/50-mod-unmask.conf" ] && echo present || echo absent)"
check "3 the module file is gone" absent "$([ -e "$OWN/modules/$SO" ] && echo present || echo absent)"
check "3 the fail-safe's marker says why" yes "$(grep -q 'does not load the module' "$T/var/lib/unmask/nginx/.native-failsafe" 2>/dev/null && echo yes || echo no)"
check "3 nginx.conf is as the operator left it" same "$(conf_same "$T/nginx.conf.wired")"
echo yes > "$T/compat"
place; rc=$?
check "3 built --with-compat again, it is placed again" "0 MODULE-1.26.3" "$rc $(cat "$OWN/modules/$SO" 2>/dev/null)"

# --- 4. a fork that names an nginx version ---
echo fork > "$T/kind"
place; rc=$?
check "4 the placer refuses a fork" 1 "$rc"
check "4 it says so" yes "$(out_has "a fork of nginx, not nginx 1.26.3 -- nothing placed")"
check "4 the module is taken out" absent "$([ -e "$OWN/modules/$SO" ] && echo present || echo absent)"
echo nginx > "$T/kind"
place

# --- 5. no module for this nginx's version ---
mv "$BUNDLE/ngx_http_unmask_module-1.26.3.so" "$T/held.so"
place; rc=$?
check "5 the placer says none was placed" 1 "$rc"
check "5 it names the version" yes "$(out_has "no module for nginx 1.26.3 -- nothing placed")"
check "5 the loader and the module are gone" "absent absent" "$([ -e "$OWN/modules-enabled/50-mod-unmask.conf" ] && echo present || echo absent) $([ -e "$OWN/modules/$SO" ] && echo present || echo absent)"
check "5 nginx.conf still carries the operator's lines, untouched" same "$(conf_same "$T/nginx.conf.wired")"
mv "$T/held.so" "$BUNDLE/ngx_http_unmask_module-1.26.3.so"

# --- 5b. an nginx newer than the plugin ---
# The module of the patch release before it is tried with this nginx, and
# placed for it when it passed.
place
TRIED=$T/var/lib/unmask/plugin/.module-tried
echo 1.26.4 > "$T/version"
check "5b the module in place is for the nginx before" fails "$(nginx_t)"
place; rc=$?
check "5b a module for this nginx is placed" "0 MODULE-1.26.4" "$rc $(cat "$OWN/modules/$SO" 2>/dev/null)"
check "5b it says which one was tried, and that it works" "yes yes" "$(out_has "no module for nginx 1.26.4 in this package, which is older; there is one for 1.26.3") $(out_has "nginx 1.26.4 works with the module built for nginx 1.26.3 (3 answers")"
check "5b nginx loads, with the full configuration and no marker" "passes full none" "$(nginx_t) $(rendered) $(marker)"
check "5b the trial is noted" "nginx: 1.26.4" "$(cat "$TRIED" 2>/dev/null)"
check "5b and nothing else is left of it" "$SO" "$(ls -A "$OWN/modules")"
ino=$(stat -c %i "$OWN/modules/$SO")
echo "nothing is tried now" > "$T/trial-fails"
place; rc=$?
check "5b the next start finds it unchanged, and tries nothing" "0 yes $ino yes" "$rc $(out_has "module unchanged") $(stat -c %i "$OWN/modules/$SO") $(out_has "(tried 2026-12-28 07:02 UTC)")"
rm -f "$T/trial-fails"
# The plugin that has the module for it.
echo "MODULE-1.26.4" > "$BUNDLE/ngx_http_unmask_module-1.26.4.so"
: > "$T/calls.log"
place; rc=$?
check "5b a plugin with a module for it: that one, and no trial" "0 yes 0 absent" "$rc $(out_has "exact match: ngx_http_unmask_module-1.26.4.so") $(grep -c '^unmask try-module' "$T/calls.log") $(is_there "$TRIED")"
rm -f "$BUNDLE/ngx_http_unmask_module-1.26.4.so"
# One that does not work with this nginx.
echo "worker process 7 exited on signal 11" > "$T/trial-fails"
place; rc=$?
check "5b a trial that failed: nothing is placed" "1 none absent" "$rc $(cat "$OWN/modules/$SO" 2>/dev/null || echo none) $(is_there "$OWN/modules-enabled/50-mod-unmask.conf")"
check "5b it says what was wrong" "yes yes" "$(out_has "no module for nginx 1.26.4 -- nothing placed") $(out_has "    worker process 7 exited on signal 11")"
check "5b so does the marker" yes "$(marker_says "reason: nginx 1.26.4 is newer than this package, and the module built for 1.26.3 could not be placed for it: worker process 7 exited on signal 11")"
check "5b nginx starts without the module" "passes degraded" "$(nginx_t) $(rendered)"
# nginx waits for this script with every start: what failed is not tried with
# each.  Somebody who runs the script wants to know.
place --nginx-start; rc=$?
check "5b the next start does not try it again, and says the same" "1 1 yes degraded" "$rc $(grep -c . "$T/trials") $(marker_says "could not be placed for it: worker process 7 exited on signal 11") $(rendered)"
place; rc=$?
check "5b by hand it is tried again" "1 2" "$rc $(grep -c . "$T/trials")"
echo "module \"/x/$SO\" is not binary compatible" > "$T/trial-fails"
place; rc=$?
check "5b one built without --with-compat is told so" "1 yes yes" "$rc $(out_has "    module \"/x/$SO\" is not binary compatible") $(out_has "configured --with-compat")"
rm -f "$T/trial-fails"
place; rc=$?
check "5b once it passes, everything is back" "0 MODULE-1.26.4 full none" "$rc $(cat "$OWN/modules/$SO" 2>/dev/null) $(rendered) $(marker)"
echo fork > "$T/kind"
: > "$T/calls.log"
place; rc=$?
check "5b a fork is not tried" "1 0 yes" "$rc $(grep -c '^unmask try-module' "$T/calls.log") $(out_has "a fork of nginx, not nginx 1.26.4")"
echo nginx > "$T/kind"
rm -f "$T/version"

# --- 6. a load_module the operator wrote themselves ---
{ echo "load_module \"/opt/own/$SO\";"; cat "$T/nginx.conf.orig"; } > "$PREFIX/conf/nginx.conf"
cp "$PREFIX/conf/nginx.conf" "$T/nginx.conf.own"
place; rc=$?
check "6 the placer succeeds" 0 "$rc"
check "6 no second loader is put beside the operator's line" absent "$([ -e "$OWN/modules-enabled/50-mod-unmask.conf" ] && echo present || echo absent)"
check "6 it says the include follows upgrades, the line does not" yes "$(out_has "follows every upgrade of unmask and of nginx")"
check "6 the operator's line is theirs: nginx.conf is as it was" same "$(conf_same "$T/nginx.conf.own")"
check "6 their line loads the module: the full configuration is back" "none full" "$(marker) $(rendered)"
check "6 and the note for doctor counts their line" ok "$(note)"

# --- 7. the nginx is built again: what the watch on its binary does ---
# A panel removes the build, installs another, puts an nginx.conf in place
# and runs nginx -t on it before it starts anything; when that fails it stops
# there and no nginx runs.
rm -rf "$T"
new_root
wired_conf() {
    {
        echo "include $OWN/modules-enabled/*.conf;"
        echo "user  www www;"
        echo "events { }"
        echo "http"
        echo "    {"
        echo "include $OWN/conf.d/*.conf;"
        echo "        include mime.types;"
        echo "        include $T/site/*.conf;"
        echo "    }"
    } > "$PREFIX/conf/nginx.conf"
}
place
wired_conf                      # the operator adds the two lines ...
: > "$T/site-uses-unmask"       # ... and a site includes server.inc
place; rc=$?
check "7 wired, a site protected: nothing is out" "0 none full passes" "$rc $(marker) $(rendered) $(nginx_t)"
check "7 the watch follows the link to the binary itself" "PathChanged=$T/stub/nginx" "$(grep '^PathChanged=' "$T/$WATCH_REL" 2>/dev/null)"
n=$(renders)
place --nginx-changed; rc=$?
check "7 the watch fires on the same build (a touch, a chmod): nothing is done" "0 none $n present" "$rc $(marker) $(renders) $(is_there "$OWN/modules/$SO")"

echo "# another build" >> "$T/stub/nginx"
cp "$PREFIX/conf/nginx.conf" "$T/nginx.conf.before"
: > "$T/calls.log"
place --nginx-changed; rc=$?
ran=$(grep -c '^nginx -[^Vv]' "$T/calls.log")
check "7 another build: the watch's run succeeds" 0 "$rc"
check "7 the module and its loader are out" "absent absent" "$(is_there "$OWN/modules/$SO") $(is_there "$OWN/modules-enabled/50-mod-unmask.conf")"
check "7 the marker asks for the inert render, and says why" "inert yes" "$(marker) $(marker_says 'the nginx binary changed')"
check "7 the files are rendered again, inert" "1 inert" "$(renders) $(rendered)"
check "7 nginx.conf is not touched" same "$(conf_same "$T/nginx.conf.before")"
check "7 what was noted of the old build's nginx.conf is dropped" none "$(note)"
check "7 it says what happens next" yes "$(out_has "the next build loads its configuration")"
check "7 nginx -t passes with the operator's lines there" passes "$(nginx_t)"
check "7 the watch's run asks nginx for its build options and nothing else" 0 "$ran"
place --nginx-changed
check "7 fired again, out already: nothing more is done" 1 "$(renders)"
cp "$T/nginx.conf.orig" "$PREFIX/conf/nginx.conf"
check "7 an older nginx.conf without the lines loads too, protected site and all" passes "$(nginx_t)"

# --- 8. the new build does not take the module (built without --with-compat) ---
# nginx's service starts it: the ordinary run.
echo no > "$T/compat"
place; rc=$?
check "8 the placer refuses" 1 "$rc"
check "8 unmask stays out, for the reason of now" "inert yes" "$(marker) $(marker_says 'does not load the module')"
check "8 rendered inert" inert "$(rendered)"
check "8 nginx -t passes: the sites start, without unmask" passes "$(nginx_t)"
check "8 the refused build's nginx.conf is noted for doctor all the same" "missing: main http" "$(note)"

# --- 9. built again --with-compat, the nginx.conf still without the lines ---
echo yes > "$T/compat"
echo "# a third build" >> "$T/stub/nginx"
place --nginx-changed
place; rc=$?
check "9 the module is placed for the build" "0 MODULE-1.26.3" "$rc $(cat "$OWN/modules/$SO" 2>/dev/null)"
check "9 the lines are missing: unmask stays out, and the marker says that" "inert yes" "$(marker) $(marker_says "does not include unmask's directories (missing: main http)")"
check "9 the two lines are named" "yes yes" "$(out_has "<- as the first line of the file") $(out_has "<- as the first line inside http { }")"
check "9 it says what it waits for" yes "$(out_has "stays rendered without unmask until")"
check "9 rendered inert, and nginx -t passes" "inert passes" "$(rendered) $(nginx_t)"
check "9 the watch's run finds the build it knows: the module stays" present "$(place --nginx-changed; is_there "$OWN/modules/$SO")"

# --- 10. the operator adds the lines, and nginx is started again ---
wired_conf
check "10 with the lines added and nothing run yet, nginx -t passes" passes "$(nginx_t)"
place; rc=$?
check "10 the ordinary run puts the full configuration back" "0 none full" "$rc $(marker) $(rendered)"
check "10 it says the fail-safe cleared" yes "$(out_has "fail-safe cleared")"
check "10 nginx -t passes with the module wired" passes "$(nginx_t)"

# --- 11. the nginx is gone: a panel between two builds ---
rm -f "$T/stub/unmask-test-nginx"
: > "$T/calls.log"
place --nginx-changed; rc=$?
check "11 the watch's run takes unmask out" "0 inert absent absent" "$rc $(marker) $(is_there "$OWN/modules/$SO") $(is_there "$OWN/modules-enabled/50-mod-unmask.conf")"
check "11 the marker says the binary is gone" yes "$(marker_says 'the nginx binary is gone')"
check "11 rendered inert, and no nginx was run" "inert 0" "$(rendered) $(grep -c '^nginx ' "$T/calls.log")"
place; rc=$?
check "11 the ordinary run without an nginx says so, and unmask stays out" "1 yes inert" "$rc $(out_has 'no nginx command on this host') $(marker)"
ln -s nginx "$T/stub/unmask-test-nginx"

# --- 12. the http include after the sites ---
# A server that includes server.inc names a log format the http directory
# defines; read after the sites, it is not defined yet.  nginx does not start
# on that -- with the module out either.  The last step is the inert render.
wired_conf
: > "$T/http-after-sites"
place; rc=$?
check "12 the placer ends in 1: nginx is left without the module" 1 "$rc"
check "12 the full configuration does not load, nor the one without the module" yes "$(out_has "nginx -t still fails on unmask's files without the module")"
check "12 so the include files are rendered with nothing in them" "inert inert yes" "$(marker) $(rendered) $(out_has "rendered with nothing in them")"
check "12 and nginx -t passes" passes "$(nginx_t)"
rm -f "$T/http-after-sites"
place; rc=$?
check "12 with the line moved ahead of the sites, the full configuration is back" "0 none full passes" "$rc $(marker) $(rendered) $(nginx_t)"

# --- 13. a long configuration, where SIGPIPE is ignored ---
# systemd starts its services that way, and this runs before every nginx
# start: a reader that stops at the first match leaves its writers saying
# "Broken pipe" into the journal.
: > "$T/long-dump"
( trap '' PIPE; place )
check "13 nothing is written into a closed pipe" 0 "$(grep -ci 'broken pipe' "$T/err")"
check "13 and the run did what it does" yes "$(out_has "module unchanged")"

# --- 14. the first nginx this plugin sees is one it refuses ---
# Installed after the plugin, or by a panel's Quick install: watched all the
# same -- it is the one that will be built again.
rm -rf "$T"
new_root
echo no > "$T/compat"
place; rc=$?
check "14 refused" 1 "$rc"
check "14 the watch is written for it, and switched on" "PathChanged=$T/stub/nginx yes" "$(grep '^PathChanged=' "$T/$WATCH_REL" 2>/dev/null) $(systemctls | grep -q 'restart unmask-nginx-binary.path' && echo yes || echo no)"
check "14 and its nginx.conf is noted for doctor" "missing: main http" "$(note)"

# --- 15. the render cannot run when the binary changes ---
# No database to read the settings from: the include files stay as they
# were, and the watch's run says so instead of saying they are empty.
rm -rf "$T"
new_root
place
echo "# another build" >> "$T/stub/nginx"
: > "$T/render-fails"
place --nginx-changed; rc=$?
check "15 the watch's run ends without an error of its own" 0 "$rc"
check "15 the module is out, and the marker asks for the inert render" "absent inert" "$(is_there "$OWN/modules/$SO") $(marker)"
check "15 it says the files are as they were, and what to run" "yes yes no" "$(out_has "could not run") $(out_has "unmask render-nginx") $(out_has "carry nothing, so the next build")"
rm -f "$T/render-fails"

# --- 16. no systemd: no watch, and the words for it ---
rm -rf "$T"
new_root
rmdir "$T/run/systemd/system"
place; rc=$?
check "16 the placer succeeds" 0 "$rc"
check "16 no watch is written, and systemd is not asked" "absent absent " "$(is_there "$T/$WATCH_REL") $(is_there "$T/$BUILD_WATCH_REL") $(systemctls)"
check "16 it says to run the placer before the rebuilt nginx starts" yes "$(out_has "BEFORE it is started")"

# --- 17. no nginx on the host, and nothing wired ---
# The rpm and deb packages install no nginx, so the placer meets a host
# without one: it says so, says how the module gets placed once there is
# one, and writes nothing.
rm -rf "$T"
new_root
rm -f "$T/stub/unmask-test-nginx"
: > "$T/calls.log"
place; rc=$?
check "17 without an nginx the placer says so and places nothing" "1 yes" "$rc $(out_has 'no nginx command on this host, so no module was placed')"
check "17 it names the run that places the module later" yes "$(out_has "sudo sh $T/usr/share/unmask/plugin/place-module.sh")"
check "17 nothing is written: no marker, no render, no watch, no module" "none 0 absent absent" "$(marker) $(renders) $(is_there "$T/$WATCH_REL") $(is_there "$OWN/modules/$SO")"

# --- 18. the nginx is linked into /usr/local/sbin and nowhere else ---
# Where a build by hand is commonly linked: on a root shell's PATH and
# systemd's, not on the one apt and rpm give a package's scripts.  The
# placer looks there when the PATH it was given has no nginx.
rm -rf "$T"
new_root
mkdir -p "$T/usr/local/sbin" && mv "$T/stub/unmask-test-nginx" "$T/usr/local/sbin/unmask-test-nginx"
ln -sf "$T/stub/nginx" "$T/usr/local/sbin/unmask-test-nginx"
place; rc=$?
check "18 an nginx only in /usr/local/sbin is found and gets its module" "0 yes MODULE-1.26.3" "$rc $(out_has "an nginx built from source") $(cat "$OWN/modules/$SO" 2>/dev/null)"

# --- 19. an nginx built without the realip module ---
# unmask's http files read $realip_remote_addr, and that nginx has no such
# variable: with them included it does not load its configuration, and its
# error names no file of unmask's.  So it gets nothing to read -- not the
# module, not the links in the http directory, not a directive in what a
# server block includes -- and is told which configure option it lacks.
rm -rf "$T"
new_root
mkdir -p "$T/usr/share/unmask" "$T/var/lib/unmask/nginx" "$OWN/conf.d"
: > "$T/usr/share/unmask/nginx-reload-if-stale.sh"          # unmask-web-nginx is installed
echo "upstream unmask_daemon { server 127.0.0.1:9477; }" > "$T/var/lib/unmask/nginx/upstream.conf"
echo "# lb gate" > "$T/var/lib/unmask/nginx/forward-auth-lbtrust.conf"
web_links() { echo "$(is_there "$OWN/conf.d/00-unmask-upstream.conf") $(is_there "$OWN/conf.d/zz-unmask-fa-lbtrust.conf")"; }
place; rc=$?
check "19 with the module, the placer puts the web package's links beside http.inc" "0 present present" "$rc $(web_links)"
: > "$T/no-realip"
: > "$T/calls.log"
place; rc=$?
check "19 an nginx without the realip module is refused" "1 yes" "$rc $(out_has "this nginx cannot read unmask's configuration -- nothing placed")"
check "19 the option to add is named" yes "$(out_has "Add --with-http_realip_module to its configure line")"
check "19 the module and its loader are out" "absent absent" "$(is_there "$OWN/modules/$SO") $(is_there "$OWN/modules-enabled/50-mod-unmask.conf")"
check "19 nothing is left in the http directory" "absent absent absent" "$(is_there "$OWN/conf.d/00-unmask.conf") $(web_links)"
check "19 the marker asks for the inert render, and says why" "inert yes inert" "$(marker) $(marker_says 'built without --with-http_realip_module') $(rendered)"
check "19 nginx.conf is as it was, and nginx was not run for a test" "same 0" "$(conf_same "$T/nginx.conf.orig") $(grep -c '^nginx -t' "$T/calls.log")"
# The nginx from before that build is still running, with the module loaded:
# it goes on protecting the sites, and is to be left alone.
KEEPS="still has the module loaded and goes on protecting the sites"
DONT="Do NOT reload or restart it before the cause is fixed"
check "19 no nginx runs: nothing is said of one" "no no" "$(out_has "$KEEPS") $(out_has "$DONT")"
mkdir -p "$T/proc/100"
printf 'nginx: master process %s/sbin/nginx\0' "$PREFIX" > "$T/proc/100/cmdline"
echo "7f30-7f40 r-xp 00000000 fd:00 78 $OWN/modules/$SO (deleted)" > "$T/proc/100/maps"
place; rc=$?
check "19 the nginx from before that build still runs: it keeps the module, and is to be left alone" "1 yes yes" "$rc $(out_has "$KEEPS") $(out_has "$DONT")"
rm -rf "$T/proc/100"
# A file of the operator's under one of the names is not a link, and stays.
echo "# the operator's own" > "$OWN/conf.d/00-unmask-upstream.conf"
place --verify; rc=$?
check "19 the web package's check does the same, without the report" "0 no inert" "$rc $(out_has "nothing placed") $(marker)"
check "19 a file of that name is the operator's and stays" present "$(is_there "$OWN/conf.d/00-unmask-upstream.conf")"
rm -f "$OWN/conf.d/00-unmask-upstream.conf"
# With no render to do it, the files a server block includes are emptied here.
: > "$T/render-fails"
echo "access_log syslog:server=unix:/run/unmask/log.sock unmask_minimal;" > "$T/var/lib/unmask/nginx/server.inc"
echo "limit_req zone=unmask_default burst=20 nodelay;" > "$T/var/lib/unmask/nginx/protect.inc"
place; rc=$?
check "19 refused, and unmask cannot render: no directive is left in what a server block includes" "1 0" \
      "$rc $(cat "$T/var/lib/unmask/nginx/server.inc" "$T/var/lib/unmask/nginx/protect.inc" | grep -vc '^#')"
rm -f "$T/render-fails"
# Built again with the module: the ordinary run places everything back.
rm -f "$T/no-realip"
place; rc=$?
check "19 built again with the realip module: placed, and the links are back" "0 MODULE-1.26.3 present present present" "$rc $(cat "$OWN/modules/$SO" 2>/dev/null) $(is_there "$OWN/conf.d/00-unmask.conf") $(web_links)"
# Without unmask-web-nginx its links are not the placer's to make.
rm -f "$T/usr/share/unmask/nginx-reload-if-stale.sh" "$OWN/conf.d/00-unmask-upstream.conf" "$OWN/conf.d/zz-unmask-fa-lbtrust.conf"
place; rc=$?
check "19 without the web package, its links are not made" "0 absent absent" "$rc $(web_links)"

# --- 20. the nginx is updated: a build that is tested before it is put in place ---
# aaPanel's Update.  It compiles the new version in <prefix>/src, runs that
# build's nginx -t on the configuration in use, and only then replaces the
# binary and restarts nginx's service.  The processes are stand-ins too, in
# a /proc of the test's own.
#
# proc <pid> <its directory> <its file> <with|without> <argument>...: a
# process; "-" for what does not matter.  with: it maps unmask's module.
proc() {
    _p=$T/proc/$1
    rm -rf "$_p"; mkdir -p "$_p"
    [ "$2" = - ] || ln -s "$2" "$_p/cwd"
    [ "$3" = - ] || ln -s "$3" "$_p/exe"
    { echo "7f10-7f20 r-xp 00000000 fd:00 77 /usr/lib64/libc.so.6"
      [ "$4" != with ] || echo "7f30-7f40 r-xp 00000000 fd:00 78 $OWN/modules/$SO"
    } > "$_p/maps"
    shift 4
    for _a in "$@"; do printf '%s\0' "$_a"; done > "$_p/cmdline"
}
no_proc() { for _p in "$@"; do rm -rf "$T/proc/$_p"; done; }
# nginx_up <with|without>: the nginx that runs.
nginx_up() {
    proc 100 / "$T/stub/nginx" "$1" "nginx: master process $PREFIX/sbin/nginx"
    proc 101 / "$T/stub/nginx" "$1" "nginx: worker process"
}
# An unmask in place: nginx 1.26.3 with the two lines, a site that uses it,
# running with the module; a module for 1.28.3 in the bundle as well.
updating_root() {
    rm -rf "$T"
    new_root
    echo "MODULE-1.28.3" > "$BUNDLE/ngx_http_unmask_module-1.28.3.so"
    place
    wired_conf
    : > "$T/site-uses-unmask"
    place
    nginx_up with
    proc 102 / "$T/stub/nginx" without nginx -T        # somebody's nginx -T: no master, says nothing
    : > "$T/calls.log"
}
# build_starts: the panel's script at work in <prefix>/src, the first object there.
BUILD_OPTS="--with-http_realip_module --with-compat"
build_starts() {
    rm -rf "$PREFIX/src"
    mkdir -p "$PREFIX/src/objs/src/core"
    : > "$PREFIX/src/objs/src/core/nginx.o"
    mkdir -p "$PREFIX/src/src/core"
    printf '#define NGINX_VERSION      "%s"\n' "${BUILD_VERSION:-1.28.3}" > "$PREFIX/src/src/core/nginx.h"
    printf '#define NGX_CONFIGURE " --prefix=%s --with-cc-opt='"'-O2 -g'"' %s"\n#define NGX_COMPILER  "gcc"\n' "$PREFIX" "$BUILD_OPTS" > "$PREFIX/src/objs/ngx_auto_config.h"
    proc 200 "$PREFIX/src" /usr/bin/bash - /bin/bash nginx.sh update 1.28
    proc 201 "$PREFIX/src" /usr/bin/make - make -j1
}
build_ends() { no_proc 200 201; }
# The watch's run goes on for as long as the build does: in the background,
# with its number and how it ended in files.
watch_starts() {
    rm -f "$T/watch.pid" "$T/watch.rc"
    (
        PATH="$T/stub:$PATH" "$SH" -c 'echo $$ > "$1"; shift; exec "$@"' - "$T/watch.pid" "$SH" "$T/place-module.sh" --nginx-building > "$T/watch.out" 2>&1
        echo $? > "$T/watch.rc"
    ) 2>/dev/null &
}
watch_says() { grep -qF -- "$1" "$T/watch.out" && echo yes || echo no; }
watch_runs() { [ -s "$T/watch.rc" ] && echo no || echo yes; }
# within <command>: wait for it to be true, a minute at the most.  It is true
# in a second or two; on a host busy with other work it has taken over ten.
within() { _w=0; until eval "$1"; do _w=$((_w+1)); [ $_w -lt 600 ] || return 1; sleep 0.1; done; }
# watch_said <words>: wait for the watch to say it.  It does so after it has
# put the files in place, so the files being there does not mean it has.
watch_said() { within "[ \"\$(watch_says '$1')\" = yes ]"; }
watch_ends() {
    if ! within '[ -s "$T/watch.rc" ]'; then echo "still runs"
    elif [ "$(cat "$T/watch.rc")" = 0 ]; then echo ended
    else echo "failed: $(cat "$T/watch.rc")"
    fi
}
building() { sed -n 's/^building: //p' "$T/$MARKER_REL" 2>/dev/null; }
module() { cat "$OWN/modules/$SO" 2>/dev/null || echo none; }
new_build_t() { PATH="$T/stub:$PATH" NGINX_STUB_VERSION=1.28.3 nginx -t 2>&1; }

updating_root
build_starts
check "20 the panel's test of the new build fails on the module in place" yes "$(new_build_t | grep -qF "version 1026003 instead of 1028003 in $OWN/modules-enabled/50-mod-unmask.conf:1" && echo yes || echo no)"
watch_starts
within '[ "$(rendered)" = inert ]'
watch_said "keeps the module and the configuration"
check "20 the watch has the module and its loader out" "none absent" "$(module) $(is_there "$OWN/modules-enabled/50-mod-unmask.conf")"
check "20 the marker asks for the inert render, and says what it is for" "inert $PREFIX/src" "$(marker) $(building)"
check "20 the panel's test of the new build passes" "nginx: configuration file $PREFIX/conf/nginx.conf test is successful" "$(new_build_t)"
check "20 what was noted of the nginx.conf in use stays" ok "$(note)"
check "20 it says that the nginx that runs keeps the module" yes "$(watch_says "keeps the module and the configuration")"
sleep 1
check "20 it is done once, and the watch goes on with the build" "1 yes" "$(renders) $(watch_runs)"
# The panel stops nginx and replaces the binary: the other watch fires.
no_proc 100 101
echo "# the new build" >> "$T/stub/nginx"; echo 1.28.3 > "$T/version"
place --nginx-changed; rc=$?
check "20 the watch on the binary finds it out already" "0 1 $PREFIX/src" "$rc $(renders) $(building)"
# nginx's service is restarted: the ordinary run comes first.
place; rc=$?
check "20 nginx starts with the module for the new version, and all of unmask" "0 MODULE-1.28.3 none full passes" "$rc $(module) $(marker) $(rendered) $(nginx_t)"
nginx_up with
sleep 1
check "20 the watch leaves it to the new nginx" "MODULE-1.28.3 none yes yes" "$(module) $(marker) $(watch_runs) $(watch_says "the new build is in place")"
rm -rf "$PREFIX/src"
build_ends
check "20 the panel is done: the watch ends" "ended yes" "$(watch_ends) $(watch_says "is over")"
check "20 and everything is as the new nginx has it" "MODULE-1.28.3 none full passes" "$(module) $(marker) $(rendered) $(nginx_t)"

# --- 21. the build comes to nothing ---
# It does not compile, or its nginx -t fails on something else.  The nginx in
# use was not touched, and what it would load is put back.
updating_root
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
build_ends
check "21 the watch ends" ended "$(watch_ends)"
check "21 the module for the nginx in use is back, and the full configuration" "MODULE-1.26.3 none full passes" "$(module) $(marker) $(rendered) $(nginx_t)"
check "21 the nginx that runs never lost it: no reload is asked for" "yes no" "$(watch_says "is over") $(watch_says "reload it")"

# The new build's test fails on an error of the operator's own.  So does the
# run at the end, and what was there before the build is back all the same:
# once the error is mended a reload is enough, and loads all of unmask.
updating_root
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
: > "$T/broken"
check "21 the panel's test stops at the operator's error" yes "$(new_build_t | grep -qF 'unknown directive "bogus"' && echo yes || echo no)"
build_ends
check "21 the watch ends, and the error is named" "ended yes" "$(watch_ends) $(watch_says 'unknown directive "bogus"')"
check "21 the module is back, and the full configuration" "MODULE-1.26.3 none full" "$(module) $(marker) $(rendered)"
rm -f "$T/broken"
check "21 the error mended, the configuration loads" passes "$(nginx_t)"

# The render cannot run when the build is over: the files on disk are still
# the empty ones, and that is no longer a build's doing.
updating_root
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
: > "$T/render-fails"
build_ends
check "21 no render at the end: the marker is the fail-safe's, and says what to run" "ended inert  yes" "$(watch_ends) $(marker) $(building) $(marker_says "run: sh $T/usr/share/unmask/plugin/place-module.sh")"
rm -f "$T/render-fails"
place
check "21 that run puts everything back" "MODULE-1.26.3 none full" "$(module) $(marker) $(rendered)"

# The panel is stopped between taking the old binary away and putting the new
# one there: no nginx is left to place anything for.
for why in "nginx is not installed" "could not be put back after it"; do
    updating_root
    build_starts
    watch_starts
    within '[ "$(rendered)" = inert ]'
    no_proc 100 101
    rm -f "$T/stub/unmask-test-nginx"
    place --nginx-changed
    # Second time round, without unmask's last link in the http directory: the
    # run at the end finds nothing of its own to speak for.
    [ "$why" = "nginx is not installed" ] || rm -f "$OWN/conf.d/00-unmask.conf"
    build_ends
    check "21 no nginx at the end: the marker is the fail-safe's ($why)" "ended inert  yes" "$(watch_ends) $(marker) $(building) $(marker_says "$why")"
done

# --- 22. nginx is restarted while the build goes on ---
updating_root
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
no_proc 100 101                 # stopped; the ordinary run before it starts
place
check "22 the ordinary run puts the module back" "MODULE-1.26.3 none full" "$(module) $(marker) $(rendered)"
sleep 1
check "22 not taken out from under an nginx that is starting" "MODULE-1.26.3 none full" "$(module) $(marker) $(rendered)"
nginx_up with                   # it has read its configuration
within '[ "$(rendered)" = inert ]'
check "22 then out again, for the build" "none $PREFIX/src inert" "$(module) $(building) $(rendered)"
build_ends
check "22 and back when the build is over" "ended MODULE-1.26.3 none full no" "$(watch_ends) $(module) $(marker) $(rendered) $(watch_says "WITHOUT unmask for now")"

# --- 23. nginx is reloaded while the build goes on ---
# What it loads then is the configuration without the module: that is an
# alarm, and the marker stops calling it a build.
updating_root
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
watch_said "keeps the module"
nginx_up without
within '[ -z "$(building)" ]'
check "23 the marker is the fail-safe's, and says why" "inert yes" "$(marker) $(marker_says "nginx was reloaded while another one is being built")"
check "23 the module stays out for the build" "none yes" "$(module) $(watch_says "runs WITHOUT unmask for now")"
build_ends
check "23 the build over, everything is back on disk" "ended MODULE-1.26.3 none full" "$(watch_ends) $(module) $(marker) $(rendered)"
check "23 and it says that nginx has to load it" yes "$(watch_says "reload it (nginx -t, then nginx -s reload)")"

# The nginx that runs has no module to begin with: not started again since
# the install, or the fail-safe has it out.  Out of the new build's way all
# the same, and an alarm from the start: nothing protects those sites.
for why in "not started again" "the fail-safe"; do
    updating_root
    nginx_up without
    [ "$why" = "not started again" ] || {
        rm -f "$OWN/modules/$SO" "$OWN/modules-enabled/50-mod-unmask.conf"
        printf 'native wiring stripped by place-module fail-safe\nreason: a test\n' > "$T/$MARKER_REL"
    }
    build_starts
    watch_starts
    within '[ "$(rendered)" = inert ]'
    watch_said "has no unmask module loaded"
    check "23 nginx runs without the module already ($why): the marker is an alarm, not a build's" "none inert  yes" "$(module) $(marker) $(building) $(marker_says "reason: nginx runs without unmask, and another one is being built")"
    check "23 and it does not say that nginx keeps the module ($why)" "no yes" "$(watch_says "keeps the module") $(watch_says "has no unmask module loaded")"
    check "23 the new build's test passes ($why)" "nginx: configuration file $PREFIX/conf/nginx.conf test is successful" "$(new_build_t)"
    build_ends
    check "23 afterwards everything is on disk, for nginx to load ($why)" "ended MODULE-1.26.3 none full yes" "$(watch_ends) $(module) $(marker) $(rendered) $(watch_says "reload it (nginx -t, then nginx -s reload)")"
done
# Loaded by a line of the operator's, from a file of another name: that is
# the module too.
updating_root
nginx_up with
sed "s|/$SO|/${SO%.so}-1.26.3.so|" "$T/proc/100/maps" > "$T/maps" && cat "$T/maps" > "$T/proc/100/maps"
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
watch_said "keeps the module"
check "23 the module under another name is the module" "$PREFIX/src yes" "$(building) $(watch_says "keeps the module")"
build_ends
check "23 and nothing is asked of nginx after it" "ended none no" "$(watch_ends) $(marker) $(watch_says "reload it")"

# --- 24. the watch fires and there is no build ---
# once: the watch's run with things as they are has nothing to do and ends.
once() { watch_starts; echo "$(watch_ends) $(module) $(marker) $(renders)"; }
updating_root
check "24 no object file (the directory was cleared)" "ended MODULE-1.26.3 none 0" "$(once)"
build_starts; build_ends
check "24 nobody at work there" "ended MODULE-1.26.3 none 0" "$(once)"
proc 300 "$PREFIX/src" /usr/bin/bash - -bash
proc 301 "$PREFIX/src/objs" /usr/bin/bash - /bin/bash --login
proc 302 "$PREFIX/src" "$T/stub/nginx" with "nginx: master process nginx"
proc 303 "$PREFIX/src (deleted)" /usr/bin/make - make
proc 304 "$PREFIX/src-old" /usr/bin/make - make
check "24 a terminal, an nginx started from there, a directory that is gone, another one" "ended MODULE-1.26.3 none 0" "$(once)"
cp "$T/stub/nginx" "$PREFIX/src/objs/nginx"
proc 200 "$PREFIX/src" /usr/bin/bash - bash nginx.sh update 1.28
check "24 the build that was compiled is the one in place" "ended MODULE-1.26.3 none 0" "$(once)"
rm -f "$PREFIX/src/objs/nginx"
proc 200 "$PREFIX/src/objs" /usr/bin/bash - sh -ec "make install"
watch_starts
within '[ "$(rendered)" = inert ]'
check "24 a shell with a command is at work" "$PREFIX/src" "$(building)"

# --- 25. the watch's run is cut short ---
# Killed in the middle: the next one takes up what it left.
kill -9 "$(cat "$T/watch.pid")"
within '[ -s "$T/watch.rc" ]'
check "25 the module is out, and the marker says it is for a build" "none $PREFIX/src" "$(module) $(building)"
no_proc 200
watch_starts
check "25 the build over by then: put back" "ended MODULE-1.26.3 none full" "$(watch_ends) $(module) $(marker) $(rendered)"

# --- 26. the plugin has no module for the version being built ---
# Nothing is taken out: the panel's test stops the update, and the nginx in
# use goes on with unmask.
updating_root
mv "$BUNDLE/ngx_http_unmask_module-1.28.3.so" "$T/held.so"
build_starts
check "26 the module stays, and so does everything else" "ended MODULE-1.26.3 none 0" "$(once)"
check "26 it says why, and what comes first" "yes yes" "$(watch_says "Nothing is changed for it: this plugin has no module for nginx 1.28.3.") $(watch_says "Update unmask-plugin-nginx first, then nginx.")"
check "26 the panel's test stops the update" yes "$(new_build_t | grep -qF "version 1026003 instead of 1028003" && echo yes || echo no)"
# The same build with a plugin that has the module, in another family's
# directory here: it is a module for that version all the same.
mkdir -p "${BUNDLE%/*}/openssl11" && mv "$T/held.so" "${BUNDLE%/*}/openssl11/ngx_http_unmask_module-1.28.3.so"
watch_starts
within '[ "$(rendered)" = inert ]'
check "26 with a plugin that has it, the test passes" "nginx: configuration file $PREFIX/conf/nginx.conf test is successful" "$(new_build_t)"
build_ends
check "26 and the end is the usual one" "ended MODULE-1.26.3 none full" "$(watch_ends) $(module) $(marker) $(rendered)"
# A patch release newer than the plugin: there is a module to try with it, so
# the build is let through, and the trial comes when that nginx is in place.
updating_root
BUILD_VERSION=1.26.4
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
check "26 a patch release newer than the plugin: the module is out of its way" "none $PREFIX/src" "$(module) $(building)"
echo "# the new build" >> "$T/stub/nginx"; echo 1.26.4 > "$T/version"
build_ends
check "26 and the module of the one before is placed for it" "ended MODULE-1.26.4 none full" "$(watch_ends) $(module) $(marker) $(rendered)"
# Where the nginx in use does not pass the trial itself, with the module it
# has, the new one would be left without unmask: it is not let through.
updating_root
BUILD_VERSION=1.26.4
echo "it does not start on the configuration of a trial" > "$T/trial-fails"
build_starts
watch_starts
within '[ "$(watch_says "this plugin has no module for nginx 1.26.4")" = yes ]'
check "26 an nginx that cannot be tried: the module stays, and the panel's test stops the build" "MODULE-1.26.3 none 0 yes" "$(module) $(marker) $(renders) $(watch_says "and the nginx in use does not pass the trial that one built for an earlier release needs (it does not start on the configuration of a trial)")"
check "26 and what to do is said" yes "$(watch_says "Update unmask-plugin-nginx first, then nginx.")"
build_ends
check "26 and nothing was changed" "ended MODULE-1.26.3 none 0" "$(watch_ends) $(module) $(marker) $(renders)"
BUILD_VERSION=1.26.2
updating_root
build_starts
check "26 one older than every module here is none to try" "ended MODULE-1.26.3 none 0" "$(once)"
BUILD_VERSION=""
# Nor for a build that has lost an option the module needs: a panel's extra
# parameter that was switched off since.
for opt in --with-compat --with-http_realip_module; do
    updating_root
    BUILD_OPTS=$(echo "--with-http_realip_module --with-compat" | sed "s/ *$opt//")
    build_starts
    check "26 a build without $opt: everything stays" "ended MODULE-1.26.3 none 0" "$(once)"
    check "26 it names $opt" "yes yes" "$(watch_says "Nothing is changed for it: it is configured without $opt, which") $(watch_says "Add $opt to its configure line")"
done
# The nginx in use does without it as well, and takes the module all the
# same: then the next one is not asked for it.
updating_root
BUILD_OPTS=--with-http_realip_module
echo no > "$T/compat"
build_starts
watch_starts
within '[ "$(rendered)" = inert ]'
check "26 an option the nginx in use does without is not asked for" "none $PREFIX/src" "$(module) $(building)"
echo yes > "$T/compat"
build_ends
check "26 and that build ends like any other" "ended MODULE-1.26.3 none full" "$(watch_ends) $(module) $(marker) $(rendered)"
BUILD_OPTS="--with-http_realip_module --with-compat"
# A source that does not say its version: out of the way, and when there
# turns out to be no module for it nginx starts without unmask, as it does
# when another build is installed outright.
updating_root
rm -f "$BUNDLE/ngx_http_unmask_module-1.28.3.so"
build_starts
rm -f "$PREFIX/src/src/core/nginx.h"
watch_starts
within '[ "$(rendered)" = inert ]'
no_proc 100 101
echo "# the new build" >> "$T/stub/nginx"; echo 1.28.3 > "$T/version"
place --nginx-changed
place; rc=$?
check "26 nginx starts without the module, and the marker says why" "1 none degraded yes" "$rc $(module) $(rendered) $(marker_says "no bundled module for host nginx 1.28.3")"
check "26 it is the fail-safe's marker, not a build's" "" "$(building)"
build_ends
check "26 and stays that" "ended degraded " "$(watch_ends) $(marker) $(building)"

# --- 27. the render cannot run ---
updating_root
: > "$T/render-fails"
build_starts
watch_starts
within '[ "$(watch_says "could not run")" = yes ]'
sleep 1
check "27 the module is out and it says what is missing, once" "none 1 yes" "$(module) $(renders) $(watch_says "unmask render-nginx")"
rm -f "$T/render-fails"
build_ends
check "27 put back when the build is over" "ended MODULE-1.26.3 none full" "$(watch_ends) $(module) $(marker) $(rendered)"
# It never ran: the files are the full ones all along, and there is nothing
# to raise an alarm for.
updating_root
: > "$T/render-fails"
build_starts
watch_starts
within '[ "$(watch_says "could not run")" = yes ]'
build_ends
check "27 no render at either end: the module is back, the files never changed, no marker" "ended MODULE-1.26.3 none full" "$(watch_ends) $(module) $(marker) $(rendered)"

# --- 28. a build that does not end ---
BUILD_LOOKS=5
updating_root
BUILD_LOOKS=
build_starts
watch_starts
check "28 the watch waits for so long and no longer" "ended yes" "$(watch_ends) $(watch_says "it is not waited for any longer")"
check "28 the module is back" "MODULE-1.26.3 none full" "$(module) $(marker) $(rendered)"

# --- 29. a disk with no room ---
# A file can be made there, and nothing written into it: a limit of 0 on the
# size of a file.  What the placer asks nginx with is an empty configuration
# then, and any nginx refuses that -- which says nothing about the module.
place_full() {
    (
        trap '' XFSZ
        ulimit -f 0
        PATH="$T/stub:$PATH" "$SH" "$T/place-module.sh" 2>&1
        echo "ended with $?"
    ) | cat > "$T/out"
}
updating_root
place_full
check "29 the module that loads stays in" "ended with 0 MODULE-1.26.3 none full passes" \
      "$(tail -1 "$T/out") $(module) $(marker) $(rendered) $(nginx_t)"
# nginx is another version by now: the module for it cannot be written, and
# the one from before does not load.
echo 1.28.3 > "$T/version"
: > "$T/render-fails"
place_full
check "29 the one for the nginx from before is taken out" "ended with 1 none present passes" \
      "$(tail -1 "$T/out") $(module) $(is_there "$T/$MARKER_REL") $(nginx_t)"
rm -f "$T/render-fails"
place; rc=$?
check "29 with room again, the one for this nginx is in" "0 MODULE-1.28.3 none full passes" \
      "$rc $(module) $(marker) $(rendered) $(nginx_t)"

rm -rf "$T"
# --- 30. an nginx that comes back on another OpenSSL ---
# An upgrade of the distribution: nginx is on OpenSSL 4 now, and the library of
# OpenSSL 3 is still on the system.  The module built for that one loads there
# and passes nginx -t -- as here -- and kills every worker at its first HTTPS
# connection.
rm -rf "$T"
new_root
ldd_says() { printf '\tlibssl.so.%s => /lib64/libssl.so.%s (0x1)\n\tlibcrypto.so.%s => /lib64/libcrypto.so.%s (0x2)\n' "$1" "$1" "$1" "$1" > "$T/ldd"; }
FOUR=$T/usr/share/unmask/plugin/openssl4
mkdir -p "$FOUR"
printf 'MODULE-1.26.3\nfor OpenSSL 4\n' > "$FOUR/ngx_http_unmask_module-1.26.3.so"
for_four() { cmp -s "$OWN/modules/$SO" "$FOUR/ngx_http_unmask_module-1.26.3.so" && echo four || echo other; }
: > "$T/usr/lib64/libcrypto.so.4"
ldd_says 3
place
wired_conf
place; rc=$?
check "30 on OpenSSL 3: placed" "0 MODULE-1.26.3 none" "$rc $(module) $(marker)"
ldd_says 4
check "30 on OpenSSL 4 nginx -t takes the module from before" passes "$(nginx_t)"
place; rc=$?
check "30 the one built for OpenSSL 4 takes its place" "0 four none full passes" "$rc $(for_four) $(marker) $(rendered) $(nginx_t)"
# An nginx newer than the package: the module of the release before it, of
# this nginx's OpenSSL.
echo 1.26.4 > "$T/version"
: > "$T/calls.log"
place; rc=$?
check "30 newer than the package: the one tried is the one for OpenSSL 4" "0 MODULE-1.26.4 $FOUR/ngx_http_unmask_module-1.26.3.so" \
      "$rc $(module) $(sed -n 's/^unmask try-module .*-module \([^ ]*\) .*/\1/p' "$T/calls.log" | sort -u)"
echo 1.26.3 > "$T/version"
# No module for this nginx among those for OpenSSL 4: the one for OpenSSL 3,
# which there is, is not it.
mv "$FOUR/ngx_http_unmask_module-1.26.3.so" "$T/held.so"
echo "MODULE-1.30.9" > "$FOUR/ngx_http_unmask_module-1.30.9.so"
place; rc=$?
check "30 no module of its version for OpenSSL 4: none" "1 none degraded passes" "$rc $(module) $(marker) $(nginx_t)"
check "30 the report lists the ones for OpenSSL 4" "yes no" "$(out_has "  - 1.30.9") $(out_has "  - 1.26.3")"
mv "$T/held.so" "$FOUR/ngx_http_unmask_module-1.26.3.so"
# An nginx with an OpenSSL of its own (the stand-in's is 1.1.1w): what counts
# is which libcrypto the system has for the module's file to name.
rm -f "$T/ldd" "$T/usr/lib64/libcrypto.so.3"
place; rc=$?
check "30 its OpenSSL built in, the system on 4 alone: the module for 4" "0 four none" "$rc $(for_four) $(marker)"
: > "$T/usr/lib64/libcrypto.so.3"
ldd_says 3
place; rc=$?
check "30 back on OpenSSL 3" "0 MODULE-1.26.3 none" "$rc $(module) $(marker)"
# An OpenSSL the bundle has no modules for.
: > "$T/usr/lib64/libcrypto.so.5"
ldd_says 5
check "30 on OpenSSL 5 nginx -t takes the module from before" passes "$(nginx_t)"
place; rc=$?
check "30 it is taken out all the same" "1 none degraded" "$rc $(module) $(marker)"
check "30 the marker names the library" yes "$(marker_says "no module for this nginx's OpenSSL (libcrypto.so.5)")"
check "30 and so does the report" yes "$(out_has "no module for this nginx's OpenSSL (libcrypto.so.5)")"
check "30 none of another family is tried" no "$(out_has "exact match")"
check "30 nginx starts without it" passes "$(nginx_t)"
check "30 no nginx runs: nothing to restart" no "$(out_has "Restart it now")"
# The nginx that runs has it loaded, on OpenSSL 5: placed by an unmask from
# before this one.
nginx_up with
echo "7f10-7f20 r-xp 00000000 fd:00 77 /usr/lib64/libcrypto.so.5.0.1" >> "$T/proc/100/maps"
place
check "30 an nginx that dies of it is to be restarted" "yes no" "$(out_has "fails every HTTPS connection.  Restart it now:") $(out_has "Do NOT reload or restart it")"
place --verify; rc=$?
check "30 the web package's check, which looks at no OpenSSL, says the same" "3 yes no" "$rc $(out_has "fails every HTTPS connection.  Restart it now:") $(out_has "Do NOT reload or restart it")"
# The nginx from before the upgrade, on OpenSSL 3, works.
nginx_up with
echo "7f10-7f20 r-xp 00000000 fd:00 77 /usr/lib64/libcrypto.so.3.5.9" >> "$T/proc/100/maps"
place
check "30 one that runs on OpenSSL 3 goes on with it" "no yes" "$(out_has "Restart it now") $(out_has "goes on protecting the sites")"
place --verify; rc=$?
check "30 ... for the web package's check as well" "1 no yes" "$rc $(out_has "Restart it now") $(out_has "goes on protecting the sites")"
no_proc 100
# Back on OpenSSL 3, or a package that has modules for 5.
ldd_says 3
place; rc=$?
check "30 on an OpenSSL there are modules for it is placed again" "0 MODULE-1.26.3 none full" "$rc $(module) $(marker) $(rendered)"
rm -rf "$T"
check "no command of any of these runs was given the lock" "" "$(sort -u "$GIVEN")"
rm -f "$GIVEN"
echo "----"
[ "$fails" -eq 0 ] && echo "place-module-selfbuilt_test: all passed" || echo "place-module-selfbuilt_test: $fails FAILED"
exit "$fails"
