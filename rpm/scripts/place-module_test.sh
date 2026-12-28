#!/bin/bash
# Unit test for resolve_libcrypto() in place-module.sh (= v0.1.1 harness, #4).
#
# Covers the OpenSSL ABI detection that the manual unmask.sh install exposed:
# nginx.org / self-built nginx links OpenSSL statically, so `ldd nginx` shows no
# libcrypto and detection must fall back to `nginx -V` then to the system SONAME.
# No VM / no nginx needed — the probe hooks are overridden per case.
#
# Run: bash rpm/scripts/place-module_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"

T=$(mktemp -d)
trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT

# Source only the functions (the guard stops before install side effects).
# Ahead of the guard the script looks at the host -- it stops where there is no
# nginx, and on musl without gcompat -- and this test is about neither.  So
# that it also runs where either is the case (an Alpine container, an image
# without nginx): stand-ins for the two commands it asks, and a copy of the
# script whose dynamic-loader paths point at nothing.
nginx() { :; }
ldd() { echo "ldd (GNU libc) 2.34"; }
sed -e "s|/lib/ld-|$T/lib/ld-|g" -e "s|/usr/sbin/unmask|$T/unmask|g" "$DIR/place-module.sh" > "$T/place-module.sh"
PLACE_MODULE_TEST=1
# shellcheck source=./place-module.sh
. "$T/place-module.sh"

fails=0
check() { # <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then printf 'PASS  %s\n' "$1"
    else printf 'FAIL  %s (expected="%s" got="%s")\n' "$1" "$2" "$3"; fails=$((fails+1)); fi
}

# --- case 1: ldd reports libcrypto directly (normal distro nginx) ---
_rl_ldd_soname() { echo "libcrypto.so.3"; }
_rl_nginx_v() { echo ""; }
_rl_have_so() { return 1; }
check "distro nginx: ldd libcrypto.so.3" "libcrypto.so.3" "$(resolve_libcrypto)"

_rl_ldd_soname() { echo "libcrypto.so.1.1"; }
check "distro nginx: ldd libcrypto.so.1.1" "libcrypto.so.1.1" "$(resolve_libcrypto)"

_rl_ldd_soname() { echo "libcrypto.so.4"; }
_rl_have_so() { [ "$1" = "libcrypto.so.3" ] || [ "$1" = "libcrypto.so.4" ]; }
check "distro nginx: ldd libcrypto.so.4, whatever else the system has" "libcrypto.so.4" "$(resolve_libcrypto)"

# --- case 2: ldd silent, nginx -V says OpenSSL 3.x (unmask.sh's static build) ---
_rl_ldd_soname() { echo ""; }
_rl_nginx_v() { echo "built with OpenSSL 3.6.2 7 Apr 2026 (running with OpenSSL 3.6.2)"; }
_rl_have_so() { return 1; }
check "static OpenSSL 3.6.2 via nginx -V" "libcrypto.so.3" "$(resolve_libcrypto)"

_rl_nginx_v() { echo "built with OpenSSL 1.1.1w  11 Sep 2023"; }
check "static OpenSSL 1.1.1w via nginx -V" "libcrypto.so.1.1" "$(resolve_libcrypto)"

_rl_nginx_v() { echo "built with OpenSSL 4.0.4 1 Dec 2026"; }
check "static OpenSSL 4.0.4 via nginx -V" "libcrypto.so.4" "$(resolve_libcrypto)"

_rl_nginx_v() { echo "built with OpenSSL 1.0.2k-fips"; }
check "static OpenSSL 1.0.2k via nginx -V" "libcrypto.so.10" "$(resolve_libcrypto)"

# --- case 2b: a static OpenSSL 1.1 / 3 / 4, and what the SYSTEM has ---
# The module's calls go into the OpenSSL inside the nginx binary either way;
# the family decides the libcrypto the module file names, which the loader
# must find.  A hosting panel's nginx is the case: built with a static 1.1.1w
# on a distribution that has libcrypto.so.3 and no libcrypto.so.1.1 -- going
# by nginx's OpenSSL alone placed a module that could not be opened.
_rl_ldd_soname() { echo ""; }
_rl_nginx_v() { echo "built with OpenSSL 1.1.1w  11 Sep 2023"; }
_rl_have_so() { [ "$1" = "libcrypto.so.3" ]; }
check "static 1.1.1w, system has only libcrypto.so.3 -> the 3 module" "libcrypto.so.3" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.1.1" ] || [ "$1" = "libcrypto.so.3" ]; }
check "static 1.1.1w, system has both -> nginx's own family" "libcrypto.so.1.1" "$(resolve_libcrypto)"
_rl_nginx_v() { echo "built with OpenSSL 3.5.4 30 Sep 2025"; }
_rl_have_so() { [ "$1" = "libcrypto.so.1.1" ]; }
check "static 3.5.4, system has only libcrypto.so.1.1 -> the 1.1 module" "libcrypto.so.1.1" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.1.1" ] || [ "$1" = "libcrypto.so.3" ]; }
check "static 3.5.4, system has both -> nginx's own family" "libcrypto.so.3" "$(resolve_libcrypto)"
# A system on OpenSSL 4 (Ubuntu 26.10, Fedora 45), with or without the
# libcrypto.so.3 other packages there still ask for.
_rl_have_so() { [ "$1" = "libcrypto.so.4" ]; }
check "static 3.5.4, system has only libcrypto.so.4 -> the 4 module" "libcrypto.so.4" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.4" ] || [ "$1" = "libcrypto.so.3" ]; }
check "static 3.5.4, system has 3 and 4 -> nginx's own family" "libcrypto.so.3" "$(resolve_libcrypto)"
_rl_nginx_v() { echo "built with OpenSSL 1.1.1w  11 Sep 2023"; }
check "static 1.1.1w, system has 3 and 4 -> the 3 module" "libcrypto.so.3" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.4" ]; }
check "static 1.1.1w, system has only libcrypto.so.4 -> the 4 module" "libcrypto.so.4" "$(resolve_libcrypto)"
_rl_nginx_v() { echo "built with OpenSSL 4.0.4 1 Dec 2026"; }
_rl_have_so() { [ "$1" = "libcrypto.so.3" ]; }
check "static 4.0.4, system has only libcrypto.so.3 -> the 3 module" "libcrypto.so.3" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.4" ] || [ "$1" = "libcrypto.so.3" ]; }
check "static 4.0.4, system has 3 and 4 -> nginx's own family" "libcrypto.so.4" "$(resolve_libcrypto)"
# 1.0 is never traded for another family, whatever the system has.
_rl_nginx_v() { echo "built with OpenSSL 1.0.2u  20 Dec 2019"; }
_rl_have_so() { [ "$1" = "libcrypto.so.3" ]; }
check "static 1.0.2u stays the 1.0 module" "libcrypto.so.10" "$(resolve_libcrypto)"

# --- case 3: ldd silent AND nginx -V inconclusive -> system SONAME ---
_rl_ldd_soname() { echo ""; }
_rl_nginx_v() { echo "built with LibreSSL 3.8.2"; }          # no OpenSSL version
_rl_have_so() { [ "$1" = "libcrypto.so.1.1" ]; }             # only 1.1 present
check "LibreSSL -> falls back to system SONAME (1.1)" "libcrypto.so.1.1" "$(resolve_libcrypto)"

_rl_nginx_v() { echo "built with BoringSSL"; }
_rl_have_so() { [ "$1" = "libcrypto.so.3" ]; }               # only 3 present
check "BoringSSL -> system SONAME (3)" "libcrypto.so.3" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.4" ]; }               # only 4 present
check "BoringSSL -> system SONAME (4)" "libcrypto.so.4" "$(resolve_libcrypto)"
_rl_have_so() { [ "$1" = "libcrypto.so.4" ] || [ "$1" = "libcrypto.so.3" ]; }
check "BoringSSL, system has 3 and 4 -> 3, which has every version" "libcrypto.so.3" "$(resolve_libcrypto)"

# --- case 4: everything silent -> empty (caller warns + defaults to openssl3) ---
_rl_ldd_soname() { echo ""; }
_rl_nginx_v() { echo ""; }
_rl_have_so() { return 1; }
check "no ldd/no -V/no SONAME -> empty" "" "$(resolve_libcrypto)"

# --- case 5: install_so — primary writable / read-only-primary fallback ---
# (the immutable-/usr path: modules dir unwritable -> /var/lib fallback)
printf 'SOBYTES' > "$T/src.so"

mkdir -p "$T/primary" "$T/fallback"
got=$(install_so "$T/src.so" "$T/primary" "$T/fallback")
check "install_so -> primary when writable" "$T/primary/$SO_NAME" "$got"
check "install_so primary content" "SOBYTES" "$(cat "$T/primary/$SO_NAME")"

mkdir -p "$T/ro"
chmod a-w "$T/ro"
got=$(install_so "$T/src.so" "$T/ro" "$T/fallback")
check "install_so -> fallback when primary read-only" "$T/fallback/$SO_NAME" "$got"
check "install_so fallback content" "SOBYTES" "$(cat "$T/fallback/$SO_NAME")"
if [ -e "$T/ro/$SO_NAME" ]; then
    check "install_so leaves nothing in read-only primary" "absent" "present"
else
    check "install_so leaves nothing in read-only primary" "absent" "absent"
fi

# Unwritable primary whose PARENT allows mkdir of a missing dir: missing
# primary is created (the normal first-install path).
got=$(install_so "$T/src.so" "$T/newdir/modules" "$T/fallback")
check "install_so mkdirs a missing primary" "$T/newdir/modules/$SO_NAME" "$got"

# --- case 6: so_in_place -- an identical module is left alone ---
# The point is the inode: replacing even an identical file gives the path a new
# one, and nginx loads a module only at startup, so the host would need an nginx
# restart for an upgrade that did not change the module.
mkdir -p "$T/live" "$T/live_fb"
printf 'SOBYTES' > "$T/live/$SO_NAME"
ino_before=$(stat -c %i "$T/live/$SO_NAME")
got=$(so_in_place "$T/src.so" "$T/live" "$T/live_fb"); rc=$?
check "so_in_place finds the identical module" "0 $T/live/$SO_NAME" "$rc $got"
check "so_in_place leaves the file's inode alone" "$ino_before" "$(stat -c %i "$T/live/$SO_NAME")"

# Same bytes but only in the fallback location counts too, on a host where the
# modules path cannot be written (immutable /usr) -- and nowhere else: what is
# there may be the daemon's user's.
rm -f "$T/live/$SO_NAME"
printf 'SOBYTES' > "$T/live_fb/$SO_NAME"
: > "$T/afile"      # no directory can be made under it, by root either
got=$(so_in_place "$T/src.so" "$T/afile/modules" "$T/live_fb"); rc=$?
check "so_in_place finds it in the fallback" "0 $T/live_fb/$SO_NAME" "$rc $got"
got=$(so_in_place "$T/src.so" "$T/live" "$T/live_fb"); rc=$?
check "so_in_place does not look there when the modules path can be written" "1 " "$rc $got"
check "so_in_place leaves nothing of the question behind" "" "$(ls -A "$T/live")"

# Different bytes: not in place, so the caller replaces it -- and the
# replacement really is a new file.
printf 'OLDBYTES' > "$T/live/$SO_NAME"
ino_before=$(stat -c %i "$T/live/$SO_NAME")
so_in_place "$T/src.so" "$T/live" "$T/nowhere" >/dev/null; rc=$?
check "so_in_place reports a changed module" "1" "$rc"
got=$(install_so "$T/src.so" "$T/live" "$T/live_fb")
check "a changed module is replaced" "SOBYTES" "$(cat "$T/live/$SO_NAME")"
[ "$(stat -c %i "$T/live/$SO_NAME")" != "$ino_before" ] && r=new || r=same
check "the replacement is a new inode (nginx restart territory)" "new" "$r"

# Nothing there at all: not in place.
so_in_place "$T/src.so" "$T/empty1" "$T/empty2" >/dev/null; rc=$?
check "so_in_place with no module installed" "1" "$rc"

# --- case 6b: a host without cmp ---
# cmp comes with diffutils, which minimal images leave out (AlmaLinux's
# container image).  There so_in_place compares by sha256sum: an identical
# module stays where it is, a changed one is still reported as changed.
mkdir -p "$T/nocmp" "$T/live2"
for t in sha256sum cut; do ln -s "$(command -v "$t")" "$T/nocmp/$t"; done
check "the stand-in PATH has no cmp" "no" "$(PATH="$T/nocmp"; command -v cmp >/dev/null 2>&1 && echo yes || echo no)"
printf 'SOBYTES' > "$T/live2/$SO_NAME"
ino_before=$(stat -c %i "$T/live2/$SO_NAME")
got=$(PATH="$T/nocmp"; so_in_place "$T/src.so" "$T/live2" "$T/nowhere"); rc=$?
check "without cmp: the identical module is found" "0 $T/live2/$SO_NAME" "$rc $got"
check "without cmp: and its inode is left alone" "$ino_before" "$(stat -c %i "$T/live2/$SO_NAME")"
printf 'OLDBYTES' > "$T/live2/$SO_NAME"
(PATH="$T/nocmp"; so_in_place "$T/src.so" "$T/live2" "$T/nowhere" >/dev/null); rc=$?
check "without cmp: a changed module is reported as changed" "1" "$rc"

# --- case 7: the fail-safe, in and out (hooks overridden: nothing on the host is touched) ---
# The marker drives `unmask render-nginx`: while it exists the render is the
# degraded one (no module), and http.inc stays linked so a vhost that includes
# server.inc still starts.  On the way back the full render is checked once
# more and stripped again if it does not load, which cannot loop.
FAILSAFE_MARKER="$T/fs/.native-failsafe"
HTTP_INC_LINKS="$T/confd/00-unmask.conf"
mkdir -p "$T/confd"
_pm_strip_module() { STRIPPED=$((STRIPPED+1)); }
_pm_render() {
    RENDERS=$((RENDERS+1))
    if [ -e "$FAILSAFE_MARKER" ]; then RENDER_MODES="$RENDER_MODES degraded"; else RENDER_MODES="$RENDER_MODES full"; fi
    return "$RENDER_RC"
}
# nginx -t answers one return code per call, in the order ngx_seq lists them.
# The script reads it through `$(...)`, a subshell, so the sequence and the
# call count live in files rather than variables.
_pm_nginx_t() {
    _rc=$(head -1 "$T/ngx_seq" 2>/dev/null); _rc=${_rc:-0}
    sed -i '1d' "$T/ngx_seq" 2>/dev/null
    echo call >> "$T/ngx_calls"
    printf '%s\n' "$NGINX_T_OUT"
    return "$_rc"
}
ngx_seq() { printf '%s\n' "$@" > "$T/ngx_seq"; : > "$T/ngx_calls"; }
ngx_calls() { wc -l < "$T/ngx_calls" | tr -d ' '; }
_pm_module_wired() { [ "$WIRED" = 1 ]; }
_pm_http_link() { LINKS=$((LINKS+1)); }
fs_reset() {
    STRIPPED=0; RENDERS=0; RENDER_MODES=""; RENDER_RC=0; WIRED=1; LINKS=0
    : > "$T/ngx_seq"; : > "$T/ngx_calls"
    rm -f "$FAILSAFE_MARKER"; : > "$T/confd/00-unmask.conf"
}
# The rendered files, as they are for the module.
fs_full() {
    mkdir -p "$T/fs"
    echo 'unmask_bv_secret                "0123";' > "$T/fs/http.inc"
    echo 'access_log syslog:server=unix:/run/unmask/log.sock unmask_minimal;' > "$T/fs/server.inc"
    echo 'limit_req zone=unmask_default burst=20 nodelay;' > "$T/fs/protect.inc"
}
linked() { [ -e "$T/confd/00-unmask.conf" ] && echo linked || echo dropped; }

# 7a: nginx -t fails on unmask's own wiring -> the module is stripped, the
# marker names the cause, the configuration is rendered degraded, http.inc
# stays linked, and nginx -t is run again to report.
fs_reset
ngx_seq 1 0; NGINX_T_OUT='nginx: [emerg] unknown directive "unmask_bv_secret" in /var/lib/unmask/nginx/http.inc:52'
verify_or_disable >/dev/null
check "7a strips the module once" "1" "$STRIPPED"
check "7a writes the marker with the cause" 'reason: nginx: [emerg] unknown directive "unmask_bv_secret" in /var/lib/unmask/nginx/http.inc:52' "$(grep '^reason:' "$FAILSAFE_MARKER")"
check "7a renders once, degraded (the marker is there first)" "1 degraded" "$RENDERS$RENDER_MODES"
check "7a keeps http.inc linked, and sees to it that it is" "linked 1" "$(linked) $LINKS"
check "7a re-tests after the render" "2" "$(ngx_calls)"

# 7b: nginx -t fails on the operator's own config -> nothing of unmask's is touched.
fs_reset
ngx_seq 1; NGINX_T_OUT='nginx: [emerg] unknown directive "foo" in /etc/nginx/conf.d/site.conf:3'
verify_or_disable >/dev/null
check "7b leaves the module alone" "0" "$STRIPPED"
check "7b writes no marker" "absent" "$([ -e "$FAILSAFE_MARKER" ] && echo present || echo absent)"
check "7b renders nothing" "0" "$RENDERS"

# 7c: no bundled module (the picker's own path) and unmask cannot render ->
# the files on disk are the ones for the module.  They are emptied, so nginx
# still starts, and http.inc stays linked for the next render that works.
directives() { cat "$T/fs/http.inc" "$T/fs/server.inc" "$T/fs/protect.inc" | grep -vc '^#'; }
inert() { grep -c '^inert:' "$FAILSAFE_MARKER"; }
fs_reset; RENDER_RC=1; fs_full
ngx_seq 0; NGINX_T_OUT=""
disable_unmask_module "no bundled module for host nginx 1.99.0" >/dev/null
check "7c strips the module" "1" "$STRIPPED"
check "7c writes the marker" "reason: no bundled module for host nginx 1.99.0" "$(grep '^reason:' "$FAILSAFE_MARKER")"
check "7c empties the files when it cannot render" "0" "$(directives)"
check "7c keeps http.inc linked" "linked" "$(linked)"
check "7c does not ask for an inert render: http.inc is read" "0" "$(inert)"
# On a full disk the marker had no room for its words.  The files give some
# back as they go.
fs_reset; fs_full; : > "$FAILSAFE_MARKER"
_pm_empty_files "the reason" inert
check "7c a marker there was no room for has its words once they are emptied" "reason: the reason 1" "$(grep '^reason:' "$FAILSAFE_MARKER") $(inert)"
_pm_empty_files "another"
check "7c one that has them keeps them" "reason: the reason 1" "$(grep '^reason:' "$FAILSAFE_MARKER") $(inert)"
# Where the files cannot be replaced either, http.inc is dropped from nginx --
# and the marker says it is not read, for the next render.
fs_reset; RENDER_RC=1; fs_full
ngx_seq 0; NGINX_T_OUT=""
( _pm_empty_files() { return 1; }; disable_unmask_module "no bundled module for host nginx 1.99.0" >/dev/null )
check "7c drops http.inc when nothing can be written" "dropped 1" "$(linked) $(inert)"

# 7d: the way back: the marker is there, a module is in place and nginx -t
# passes -> the marker goes, the full configuration is rendered and checked.
fs_reset
: > "$FAILSAFE_MARKER"
ngx_seq 0 0; NGINX_T_OUT=""
verify_or_disable >/dev/null
check "7d clears the marker" "absent" "$([ -e "$FAILSAFE_MARKER" ] && echo present || echo absent)"
check "7d renders once, full (the marker is gone first)" "1 full" "$RENDERS$RENDER_MODES"
check "7d checks the full configuration" "2" "$(ngx_calls)"
check "7d strips nothing" "0" "$STRIPPED"

# 7e: the marker is there and nginx -t passes, but no module is in place
# (the web-nginx postinstall's --verify on a host whose module is gone): the
# degraded configuration stays, nothing is rendered.
fs_reset; WIRED=0
: > "$FAILSAFE_MARKER"
ngx_seq 0; NGINX_T_OUT=""
verify_or_disable >/dev/null
check "7e keeps the marker without a module" "present" "$([ -e "$FAILSAFE_MARKER" ] && echo present || echo absent)"
check "7e renders nothing" "0" "$RENDERS"

# 7f: the way back, but the full configuration does not load (the cause is
# still there): stripped again, the marker is back, the degraded configuration
# is rendered again -- and the check is not repeated (no loop).
fs_reset
: > "$FAILSAFE_MARKER"
ngx_seq 0 1 0; NGINX_T_OUT='nginx: [emerg] "map_hash_bucket_size" directive is duplicate in /var/lib/unmask/nginx/http.inc:30'
verify_or_disable >/dev/null
check "7f strips again" "1" "$STRIPPED"
check "7f marker is back with the cause" 'reason: nginx: [emerg] "map_hash_bucket_size" directive is duplicate in /var/lib/unmask/nginx/http.inc:30' "$(grep '^reason:' "$FAILSAFE_MARKER")"
check "7f renders full, then degraded" "2 full degraded" "$RENDERS$RENDER_MODES"
check "7f runs nginx -t three times, no more" "3" "$(ngx_calls)"

# 7g: the way back, but the full configuration cannot be rendered: nginx loads
# the module with the files without it, and no request is challenged.  Only the
# marker says so, so it stays -- as it was, asking for an inert render or not,
# and for the reason it gave.
for was in "" "inert: x" "inert: nginx refuses x"; do
    fs_reset; RENDER_RC=1
    printf 'reason: no module\n%s\n' "$was" > "$FAILSAFE_MARKER"
    echo '# NATIVE FAIL-SAFE ACTIVE' > "$T/fs/http.inc"
    ngx_seq 0 0; NGINX_T_OUT=""
    verify_or_disable >/dev/null
    check "7g the marker stays while the files are without the module (${was:-not inert})" "1 ${was:+1}" \
          "$(grep -c '^reason: the configuration could not be rendered again' "$FAILSAFE_MARKER") $(inert | sed 's/^0$//')"
    check "7g ... with the cause it was inert for (${was:-not inert})" "$(case $was in *refuses*) echo 1 ;; *) echo 0 ;; esac)" \
          "$(grep -c '^inert: nginx refuses ' "$FAILSAFE_MARKER")"
    check "7g ... and the module stays in (${was:-not inert})" "0" "$STRIPPED"
done
# The full files are on disk: they were never replaced.  Nothing is out.
fs_reset; RENDER_RC=1; fs_full
echo 'reason: no module' > "$FAILSAFE_MARKER"
ngx_seq 0 0; NGINX_T_OUT=""
verify_or_disable >/dev/null
check "7g with the full files still there, the marker goes" "absent" "$([ -e "$FAILSAFE_MARKER" ] && echo present || echo absent)"

# --- case 8: the pick -- the module built for exactly the host's version, or none ---
# nginx refuses a module built for any other version, a neighbouring patch
# release of the same branch included.  Picking the "closest" one of the
# branch (what this did through 0.1.53) only reached the fail-safe by way of
# a failed nginx -t, behind a "closest match" line that read like success.
mkdir -p "$T/bundle"
for v in 1.26.2 1.26.3 1.28.3 1.30.6; do : > "$T/bundle/ngx_http_unmask_module-$v.so"; done
check "8 the bundle is listed newest first" "1.30.6 1.28.3 1.26.3 1.26.2" "$(list_versions "$T/bundle" | tr '\n' ' ' | sed 's/ $//')"
got=$(pick_bundled "$T/bundle" 1.26.3); rc=$?
check "8 the host's exact version is picked" "0 $T/bundle/ngx_http_unmask_module-1.26.3.so" "$rc $got"
got=$(pick_bundled "$T/bundle" 1.26.4); rc=$?
check "8 another patch of the same branch picks nothing" "1 " "$rc $got"
got=$(pick_bundled "$T/bundle" 1.27.0); rc=$?
check "8 a branch not bundled picks nothing" "1 " "$rc $got"
got=$(pick_bundled "$T/nowhere" 1.26.3); rc=$?
check "8 an empty bundle picks nothing" "1 " "$rc $got"
# The report an operator reads when nothing is picked: the version missing,
# the versions there, and the ways out (the pin, the build dropped into the
# bundle under the version's name).
out=$(no_module_report "$T/bundle" 1.26.4 2>&1 >/dev/null)
has() { printf '%s\n' "$out" | grep -qF -- "$1" && echo yes || echo no; }
check "8 the report names the version without a module" "yes" "$(has 'no module for nginx 1.26.4 -- nothing placed')"
check "8 the report lists what is bundled" "yes" "$(has '  - 1.26.3')"
check "8 the report says nginx wants the exact version" "yes" "$(has 'exactly its own version, 1.26.4')"
check "8 the report names the pin" "yes" "$(has 'dnf versionlock / apt-mark hold')"
check "8 the report names the build to drop into the bundle" "yes" "$(has "make build-module NGINX_VERSION=1.26.4")"
check "8 ... under the version's own name" "yes" "$(has "$T/bundle/ngx_http_unmask_module-1.26.4.so")"
check "8 the report goes to stderr only" "" "$(no_module_report "$T/bundle" 1.26.4 2>/dev/null)"
# The release of the host's own branch it can move to.  An older patch release
# is pointed at the newest one of its branch; a release newer than the bundle
# is not told to move back; a branch the bundle has nothing of says nothing.
check "8 the newest release of a branch" "1.30.6" "$(branch_newest "$T/bundle" 1.30.4)"
check "8 ... of another branch" "1.26.3" "$(branch_newest "$T/bundle" 1.26.4)"
check "8 ... none of a branch not bundled" "" "$(branch_newest "$T/bundle" 1.29.8)"
check "8 ... 1.3 is not the 1.30 branch" "" "$(branch_newest "$T/bundle" 1.3.9)"
out=$(no_module_report "$T/bundle" 1.30.4 2>&1 >/dev/null)
check "8 an older patch release is pointed at its branch's newest" "yes" "$(has 'The newest 1.30 release here is 1.30.6.  Moving nginx to it is the')"
check "8 ... with the fixes since" "yes" "$(has 'carries the fixes nginx released after 1.30.4.')"
out=$(no_module_report "$T/bundle" 1.26.4 2>&1 >/dev/null)
check "8 a release newer than the bundle is not sent back" "no" "$(has 'Moving nginx to it')"
check "8 ... it is told a later package carries it" "yes" "$(has 'nginx 1.26.4 is newer than every 1.26 release here (the newest is')"
out=$(no_module_report "$T/bundle" 1.29.8 2>&1 >/dev/null)
check "8 a branch not bundled gets neither line" "no no" "$(has 'The newest 1.29') $(has 'newer than every')"

# --- case 8b: a patch release newer than the bundle ---
# The module of the release before it, once it passed a trial with the nginx
# that is here.  Later releases of the same branch only, and numbers are
# numbers: 1.26.10 comes after 1.26.9.
printf '#!/bin/sh\nexit 0\n' > "$T/unmask"; chmod +x "$T/unmask"
check "8b a newer patch release: the newest module of its branch" "1.26.3" "$(adoptable "$T/bundle" 1.26.4)"
check "8b ... two digits of it" "1.26.3" "$(adoptable "$T/bundle" 1.26.10)"
mkdir -p "$T/gap"
for v in 1.26.2 1.26.9 1.26.10; do : > "$T/gap/ngx_http_unmask_module-$v.so"; done
check "8b a release between two bundled ones: the one before it" "1.26.2 1.26.9 1.26.10" "$(adoptable "$T/gap" 1.26.3) $(adoptable "$T/gap" 1.26.10) $(adoptable "$T/gap" 1.26.11)"
check "8b a release older than every one of its branch: none" "" "$(adoptable "$T/bundle" 1.26.1)"
check "8b another branch: none" " " "$(adoptable "$T/bundle" 1.27.1) $(adoptable "$T/bundle" 1.3.9)"
check "8b an empty bundle: none" "" "$(adoptable "$T/nowhere" 1.26.4)"
chmod -x "$T/unmask"
check "8b nothing to try it with: none" "" "$(adoptable "$T/bundle" 1.26.4)"

# The trial itself: what the script gives to \`unmask try-module\` and what it
# makes of the answer.
nginx_bin_real() { echo /opt/nginx; }
TRIED_NOTE=$T/tried
cat > "$T/unmask" <<'STUB'
#!/bin/sh
d=${0%/*}
echo "$*" >> "$d/asked"
while [ $# -gt 0 ]; do case "$1" in -out) out=$2 ;; -placed) placed=$2 ;; esac; shift; done
if [ -n "${placed:-}" ]; then
    [ "$(cat "$placed")" = ADOPTED ] || { echo "2026/12/28 07:02:27 try-module: $placed is another module" >&2; exit 1; }
    echo "nginx 1.26.4 works with it (tried before)"
    exit 0
fi
case "$(cat "$d/trial")" in
    passes) echo ADOPTED > "$out"; echo "nginx 1.26.4 works with it" ;;
    empty)  echo "nginx 1.26.4 works with it" ;;
    killed) echo half > "$out"; kill -KILL $$ ;;
    old)    echo "unknown sub-command: try-module" >&2; echo "the usage" >&2; exit 2 ;;
    slow)   echo half > "$out"; echo "$$" > "$d/slow"; exec sleep 60 ;;
    *)      echo half > "$out"; echo "2026/12/28 07:02:27 try-module: worker process 7 exited on signal 11" >&2; exit 1 ;;
esac
STUB
chmod +x "$T/unmask"
mkdir -p "$T/mods" "$T/mods_fb"
trial() { # <passes|empty|fails|killed|old> [<1: before a start of nginx>]
    : > "$T/asked"; echo "$1" > "$T/trial"; ADOPTED=""; ADOPT_COPY=""; ADOPT_SAID=""; TRY_ONCE=${2:-}
    adopt_bundled "$T/bundle/ngx_http_unmask_module-1.26.3.so" "$T/mods" "$T/mods_fb" > "$T/said"; trial_rc=$?
}
sleep 0 & gone=$!; wait $gone       # the number of a process that is no more
echo stray > "$T/mods/.$SO_NAME.trial.$gone"
trial passes
check "8b a module that passed is there, where it will be loaded from" "0 $T/mods/.$SO_NAME.trial.$$ same ADOPTED" "$trial_rc $ADOPTED $([ "$ADOPT_COPY" = "$ADOPTED" ] && echo same) $(cat "$ADOPTED")"
check "8b the trial is told the nginx, the module and the note" "try-module -nginx /opt/nginx -module $T/bundle/ngx_http_unmask_module-1.26.3.so -out $ADOPTED -note $T/tried" "$(cat "$T/asked")"
check "8b what it said is passed on" "  nginx 1.26.4 works with it" "$(cat "$T/said")"
check "8b what a killed run left is gone" "$ADOPTED" "$(ls -d "$T/mods"/.*trial*)"
# Not what one that is at it has made: where there is no flock, two can be.
sleep 30 & beside=$!
mv "$ADOPTED" "$T/mods/.$SO_NAME.trial.$beside"
trial passes 1
check "8b the copy of a run beside this one stays" "ADOPTED ADOPTED" "$(cat "$T/mods/.$SO_NAME.trial.$beside") $(cat "$ADOPTED")"
kill "$beside"; wait "$beside" 2>/dev/null; rm -f "$T/mods/.$SO_NAME.trial.$beside"
check "8b before a start of nginx: one that failed is not to be repeated" "try-module -nginx /opt/nginx -module $T/bundle/ngx_http_unmask_module-1.26.3.so -out $ADOPTED -note $T/tried -once" "$(cat "$T/asked")"
# In place from an earlier start: found there, with nothing made and nothing run.
mv "$ADOPTED" "$T/mods/$SO_NAME"
trial passes
check "8b one that is in place already is the one" "0 $T/mods/$SO_NAME  1" "$trial_rc $ADOPTED $ADOPT_COPY $(grep -c . "$T/asked")"
check "8b ... asked for by its name" "try-module -nginx /opt/nginx -module $T/bundle/ngx_http_unmask_module-1.26.3.so -placed $T/mods/$SO_NAME -note $T/tried" "$(cat "$T/asked")"
mv "$T/mods/$SO_NAME" "$T/mods_fb/$SO_NAME"
trial passes
check "8b one in the fallback is not, where the modules path can be written" "0 $T/mods/.$SO_NAME.trial.$$ 1" "$trial_rc $ADOPTED $(grep -c . "$T/asked")"
rm -f "$ADOPTED" "$T/mods_fb/$SO_NAME"
echo "of the nginx before" > "$T/mods/$SO_NAME"
trial passes
check "8b another one in place: a trial" "0 $T/mods/.$SO_NAME.trial.$$ 2" "$trial_rc $ADOPTED $(grep -c . "$T/asked")"
rm -f "$ADOPTED" "$T/mods/$SO_NAME"
rmdir "$T/mods"; old_umask=$(umask); umask 077
trial passes
umask "$old_umask"
check "8b a directory made for it can be read by the nginx of the trial" "0 drwxr-xr-x" "$trial_rc $(ls -ld "$T/mods" | cut -c1-10)"
rm -f "$ADOPTED"
trial fails
check "8b one that failed is not, and why is known" "1 none worker process 7 exited on signal 11" "$trial_rc $(ls -A "$T/mods" | grep . || echo none) $ADOPT_SAID"
trial empty
check "8b a yes with no file is a no" "1 " "$trial_rc $ADOPTED"
trial killed
check "8b one that was killed is a no, and that is said" "1 none the trial was cut off (it ended with 137); the next run of this script makes another" \
      "$trial_rc $(ls -A "$T/mods" | grep . || echo none) $ADOPT_SAID"
trial old
check "8b an unmask that knows no trial: which package to update" "1 $T/unmask is not of this version and does not know the trial: update the unmask package as well" "$trial_rc $ADOPT_SAID"
# Told to end in the middle of it: the module of the nginx before goes.
echo "of the nginx before" > "$T/mods/$SO_NAME"
echo slow > "$T/trial"
rm -f "$T/slow"
(
    trap - EXIT
    SRC=$T/bundle/ngx_http_unmask_module-1.26.3.so MODULES_PATH=$T/mods FALLBACK_SO_DIR=$T/mods_fb HOST_VER=1.26.4 ADOPT_FROM=1.26.3
    disable_unmask_module() { echo "out: $1" > "$T/out"; }
    adopt_or_leave > /dev/null 2>&1
) & stopped=$!
n=0; until [ -s "$T/slow" ] || [ $n -ge 100 ]; do sleep 0.1; n=$((n+1)); done
kill -TERM "$stopped"; kill -TERM "$(cat "$T/slow")"
wait "$stopped"; rc=$?
check "8b stopped in the middle of a trial: the module is taken out" "1 out: nginx 1.26.4 is newer than this package, and the run that was trying the module built for 1.26.3 with it was stopped" "$rc $(cat "$T/out" 2>/dev/null)"
check "8b ... and the copy is gone" "$SO_NAME" "$(ls -A "$T/mods")"
rm -f "$T/mods/$SO_NAME"
if [ "$(id -u)" != 0 ]; then
    chmod a-w "$T/mods"
    trial passes
    check "8b a modules path that cannot be written: beside the fallback" "0 $T/mods_fb/.$SO_NAME.trial.$$" "$trial_rc $ADOPTED"
    rm -f "$ADOPTED"
    chmod a-w "$T/mods_fb"
    trial passes
    check "8b neither can be written: said, and nothing is tried" "1 neither $T/mods nor $T/mods_fb can be written " "$trial_rc $ADOPT_SAID $(cat "$T/asked")"
    chmod u+w "$T/mods" "$T/mods_fb"
fi
out=$(no_module_report "$T/bundle" 1.26.4 1.26.3 "worker process 7 exited on signal 11" 2>&1 >/dev/null)
check "8b the report says what was tried, and what came of it" "yes yes yes" "$(has '1.26.3, is given its number, and placed once it passed a trial with this') $(has 'It was not placed:') $(has '    worker process 7 exited on signal 11')"
check "8b ... and how to have it tried again" "yes yes" "$(has 'To have it tried again:') $(has "    sh $PLUGIN_BASE/place-module.sh")"
SYSTEMD_RUN_DIR=$T/no-systemd
out=$(no_module_report "$T/bundle" 1.26.4 1.26.3 "worker process 7 exited on signal 11" 2>&1 >/dev/null)
check "8b ... a start of nginx is not named where nothing runs this then" "no" "$(has 'a start of nginx does so')"
mkdir -p "$SYSTEMD_RUN_DIR"
out=$(no_module_report "$T/bundle" 1.26.4 1.26.3 "worker process 7 exited on signal 11" 2>&1 >/dev/null)
check "8b ... and is under systemd" "yes" "$(has 'From a day later on, a start of nginx does so by itself.')"
out=$(no_module_report "$T/bundle" 1.26.1 2>&1 >/dev/null)
check "8b ... and nothing of it where nothing was tried" "no" "$(has 'is given its number')"

# --- case 9: the directory nginx.conf loads modules from ---
# The first absolute-path include ahead of every block: where the load_module
# conf is put, and where the removal looks for it.  The awk program behind it
# has to read under every awk the packages meet.  busybox's (Alpine) stopped on
# the earlier spelling ("bad regex"), no directory was found there, and the
# line went into nginx.conf -- on the one distribution whose nginx.conf
# includes /etc/nginx/modules/*.conf.  Run this file with busybox sh to see it.
NGINX_CONF="$T/nginx.conf"
dir_of() { printf '%s\n' "$@" > "$NGINX_CONF"; main_include_dir 2>&1; }
check "9 Debian: modules-enabled" "/etc/nginx/modules-enabled" \
      "$(dir_of 'user www-data;' 'include /etc/nginx/modules-enabled/*.conf;' 'events {' '}' 'http {' '    include /etc/nginx/conf.d/*.conf;' '}')"
check "9 RHEL: /usr/share/nginx/modules" "/usr/share/nginx/modules" \
      "$(dir_of 'user nginx;' '# Load dynamic modules. See /usr/share/doc/nginx/README.dynamic.' 'include /usr/share/nginx/modules/*.conf;' 'events {' '}' 'http {' '}')"
check "9 Alpine: /etc/nginx/modules, the first of its two" "/etc/nginx/modules" \
      "$(dir_of 'user nginx;' 'include /etc/nginx/modules/*.conf;' 'include /etc/nginx/conf.d/*.conf;' 'events {' '}' 'http {' '    include /etc/nginx/http.d/*.conf;' '}')"
check "9 nginx.org: no include ahead of the http block, none" "" \
      "$(dir_of 'user nginx;' 'events {' '}' 'http {' '    include /etc/nginx/mime.types;' '    include /etc/nginx/conf.d/*.conf;' '}')"
check "9 the http block is where it stops, however its brace is spaced" "" \
      "$(dir_of 'events { }' '  http{' '    include /etc/nginx/conf.d/*.conf;' '}')"
check "9 a commented-out include is not one" "/etc/nginx/modules" \
      "$(dir_of '# include /etc/nginx/old-modules/*.conf;' 'include /etc/nginx/modules/*.conf;' 'http {' '}')"
check "9 a relative include is passed over" "/etc/nginx/modules-enabled" \
      "$(dir_of 'include modules/*.conf;' 'include /etc/nginx/modules-enabled/*.conf;' 'http {' '}')"
# nginx takes a load_module ahead of every block and no later: after events,
# stream or mail it is "specified too late", inside one it is "not allowed
# here".  The fail-safe then took the module out of a configuration with
# nothing wrong in it.
check "9 an include between events and http comes too late for modules" "" \
      "$(dir_of 'user nginx;' 'events {' '    worker_connections 1024;' '}' 'include /etc/nginx/tcp.d/*.conf;' 'http {' '    include /etc/nginx/conf.d/*.conf;' '}')"
check "9 ... and one after an events block on one line" "" \
      "$(dir_of 'events { }' 'include /etc/nginx/tcp.d/*.conf;' 'http {' '}')"
check "9 ... or with its brace on a line of its own" "" \
      "$(dir_of 'events' '{' '}' 'include /etc/nginx/tcp.d/*.conf;' 'http' '{' '}')"
check "9 ... or on the line the block ends on" "" \
      "$(dir_of 'events {' '} include /etc/nginx/tcp.d/*.conf;' 'http {' '}')"
check "9 ... the one ahead of events is the place" "/etc/nginx/modules-enabled" \
      "$(dir_of 'include /etc/nginx/modules-enabled/*.conf;' 'events {' '}' 'include /etc/nginx/tcp.d/*.conf;' 'http {' '}')"
check "9 ... on the same line as events, too" "/etc/nginx/modules-enabled" \
      "$(dir_of 'include /etc/nginx/modules-enabled/*.conf; events { }' 'include /etc/nginx/tcp.d/*.conf;' 'http {' '}')"
check "9 an include inside a stream block is not a place for modules" "" \
      "$(dir_of 'worker_processes 1;' 'stream {' '    include /etc/nginx/stream.d/*.conf;' '}' 'events { worker_connections 64; }' 'http {' '    include /etc/nginx/conf.d/*.conf;' '}')"
check "9 ... nor is one after that block" "" \
      "$(dir_of 'stream {' '    include /etc/nginx/stream.d/*.conf;' '}' 'include /etc/nginx/modules-enabled/*.conf;' 'events { }' 'http {' '}')"
check "9 ... the one ahead of it is" "/usr/share/nginx/modules" \
      "$(dir_of 'include /usr/share/nginx/modules/*.conf;' 'stream {' '    include /etc/nginx/stream.d/*.conf;' '}' 'http {' '}')"
check "9 a block on one line, with its include" "" \
      "$(dir_of 'stream { include /etc/nginx/stream.d/*.conf; }' 'include /etc/nginx/modules/*.conf;' 'http {' '}')"
check "9 a mail block closes it as well" "" \
      "$(dir_of 'mail {' '    server_name x;' '}' 'include /etc/nginx/modules/*.conf;' 'events { }' 'http {' '}')"
check "9 a brace in a comment opens nothing" "/etc/nginx/modules" \
      "$(dir_of '# events {' 'include /etc/nginx/modules/*.conf;  # the modules {' 'http {' '}')"
rm -f "$NGINX_CONF"
check "9 no nginx.conf, none" "" "$(main_include_dir 2>&1)"

# --- case 10: the fail-safe's marker is written beside it and renamed --------
# The marker's directory is the unmask user's; a symbolic link left at its
# name had this script -- root, at every nginx start -- write into the
# link's target.
FAILSAFE_MARKER="$T/fs/.native-failsafe"
mkdir -p "$T/fs"
printf 'keep\n' > "$T/victim"
rm -f "$FAILSAFE_MARKER"; ln -s "$T/victim" "$FAILSAFE_MARKER"
_pm_marker "test reason"
check "10 the link's target is left alone" "keep" "$(cat "$T/victim")"
check "10 the marker is a file in the link's place" "file" "$([ -f "$FAILSAFE_MARKER" ] && [ ! -L "$FAILSAFE_MARKER" ] && echo file || echo other)"
check "10 the marker names the cause" "reason: test reason" "$(grep '^reason:' "$FAILSAFE_MARKER")"
check "10 the marker is readable by the daemon" "644" "$(stat -c %a "$FAILSAFE_MARKER")"
left=""
for f in "$T/fs"/.native-failsafe.*; do [ -e "$f" ] && left="$left $f"; done
check "10 nothing temporary is left" "" "$left"
# A full disk has no room for the text (a limit of 0 on the size of a file).
# The marker counts by being there.
rm -f "$FAILSAFE_MARKER"
( trap '' XFSZ; ulimit -f 0; _pm_marker "test reason" ) 2>/dev/null
check "10 with no room for its text, the marker is there" "file 0 644" \
      "$([ -f "$FAILSAFE_MARKER" ] && echo file || echo other) $(wc -c < "$FAILSAFE_MARKER" | tr -d ' ') $(stat -c %a "$FAILSAFE_MARKER")"

# --- case 11: a map_hash line of the host's that nginx reads after http.inc ---
# nginx settles the size of its map hash at the first map, and http.inc has
# maps: "directive is duplicate in /etc/nginx/conf.d/tuning.conf:3".  The
# message names nothing of unmask's, so the fail-safe left everything as it
# was, and nginx did not start.  Two such lines of the host's own bring the
# same message.  The nginx here goes by what is on the disk: LATE is the
# host's line behind http.inc, TWICE one more of its own.
_pm_nginx_t() {
    echo call >> "$T/ngx_calls"
    if [ -n "$TWICE" ] || { [ -n "$LATE" ] && grep '^map ' "$T/fs/http.inc" >/dev/null; }; then
        echo 'nginx: [emerg] "map_hash_bucket_size" directive is duplicate in /etc/nginx/conf.d/tuning.conf:3'
        echo 'nginx: configuration file /etc/nginx/nginx.conf test failed'
        return 1
    fi
    echo 'nginx: configuration file /etc/nginx/nginx.conf test is successful'
}
hash_http() { printf '%s\n' "$@" > "$T/fs/http.inc"; }
_pm_render() {
    RENDERS=$((RENDERS+1))
    [ "$RENDER_RC" = 0 ] || return "$RENDER_RC"
    if [ ! -e "$FAILSAFE_MARKER" ]; then
        RENDER_MODES="$RENDER_MODES full"; hash_http 'unmask_bv_secret "0123";' 'map $a $b { default 1; }'
    elif _pm_marker_inert; then
        RENDER_MODES="$RENDER_MODES inert"; hash_http 'geo $b { default ""; }'
    else
        RENDER_MODES="$RENDER_MODES degraded"; hash_http 'map $a $b { default 1; }'
    fi
}
hash_reset() {
    fs_reset; fs_full; LATE=""; TWICE=""
    hash_http 'unmask_bv_secret "0123";' 'map $a $b { default 1; }'
}
asked_left() { ls -A "$T/fs" | grep -c '^[.]asked'; }
marker_is() { [ -e "$FAILSAFE_MARKER" ] && echo present || echo absent; }
refused() { grep -c '^inert: nginx refuses ' "$FAILSAFE_MARKER"; }
hash_err='reason: nginx: [emerg] "map_hash_bucket_size" directive is duplicate in /etc/nginx/conf.d/tuning.conf:3'

# 11a: the module is in place.  It goes, and what is rendered has no map.
hash_reset; LATE=1
out=$(verify_or_disable; echo "$STRIPPED $RENDERS$RENDER_MODES $LINKS" > "$T/did")
check "11a the module goes, one render without a map, http.inc stays linked" "1 1 inert 1" "$(cat "$T/did")"
check "11a the marker names the host's line" "$hash_err" "$(grep '^reason:' "$FAILSAFE_MARKER")"
check "11a ... and what unmask's files hold" "1" "$(refused)"
check "11a nginx starts" "0" "$(_pm_nginx_t >/dev/null; echo $?)"
check "11a the operator is told where the line belongs" "1" "$(printf '%s\n' "$out" | grep -c "move that line to the top of http { } in $NGINX_CONF")"
check "11a nothing of the question is left" "0" "$(asked_left)"

# 11b: two lines of the host's own.  Nothing of unmask's is touched: the files
# are the ones from before, not others like them.
for was in "" "reason: no module"; do
    hash_reset; TWICE=1
    [ -z "$was" ] || echo "$was" > "$FAILSAFE_MARKER"
    before=$(cd "$T/fs" && stat -c '%n %i %Y' .native-failsafe http.inc server.inc protect.inc 2>/dev/null)
    verify_or_disable >/dev/null
    check "11b the host's own error: the module stays, nothing is rendered (${was:-no marker})" "0 0" "$STRIPPED $RENDERS"
    check "11b ... and the files are as they were (${was:-no marker})" "$before" \
          "$(cd "$T/fs" && stat -c '%n %i %Y' .native-failsafe http.inc server.inc protect.inc 2>/dev/null)"
    check "11b ... with nothing left beside them (${was:-no marker})" "0" "$(asked_left)"
done

# 11c: no module for this nginx.  What is rendered without it has the same maps.
hash_reset; LATE=1
disable_unmask_module "no bundled module for host nginx 1.99.0" >/dev/null
check "11c without the module, then without maps" "2 degraded inert" "$RENDERS$RENDER_MODES"
check "11c the marker keeps its reason, and says what the files hold" "reason: no bundled module for host nginx 1.99.0 1" \
      "$(grep '^reason:' "$FAILSAFE_MARKER") $(refused)"
check "11c nginx starts" "0" "$(_pm_nginx_t >/dev/null; echo $?)"

# 11d: every start of nginx tries again; as long as the line is there it ends
# the same way.  Once it has moved, unmask is back.
hash_reset; LATE=1
verify_or_disable >/dev/null
RENDERS=0; RENDER_MODES=""; STRIPPED=0
verify_or_disable >/dev/null
check "11d with the line still there, the module goes again" "1 2 full inert 1" "$STRIPPED $RENDERS$RENDER_MODES $(refused)"
LATE=""; RENDERS=0; RENDER_MODES=""; STRIPPED=0
verify_or_disable >/dev/null
check "11d once it has moved, the full configuration is back" "0 1 full absent" "$STRIPPED $RENDERS$RENDER_MODES $(marker_is)"

# 11e: unmask cannot render.  The files are emptied, and nginx starts.
hash_reset; LATE=1; RENDER_RC=1
verify_or_disable >/dev/null
check "11e with no render the files are emptied" "1 0 1" "$STRIPPED $(directives) $(refused)"
check "11e nginx starts" "0" "$(_pm_nginx_t >/dev/null; echo $?)"

# 11f: a run that is cut short while nginx is asked leaves the fail-safe, not
# empty files nobody knows of; the next run ends it.
hash_reset
(
    _pm_empty_files() {
        for f in http.inc server.inc protect.inc; do _pm_put "$T/fs/$f" "# emptied"; done
        exit 1
    }
    _pm_map_hash_ours "$hash_err"
)
check "11f cut short: the files are empty, and the marker is there" "0 present 1" "$(directives) $(marker_is) $(refused)"
verify_or_disable >/dev/null
check "11f the next run has unmask back, and clears up" "full absent" "${RENDER_MODES# } $(marker_is)"
LATE=1; verify_or_disable >/dev/null
check "11f ... which the question after it does as well" "0" "$(asked_left)"

echo "----"
[ "$fails" -eq 0 ] && echo "ALL PASS" || echo "$fails FAILED"
exit "$fails"
