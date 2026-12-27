#!/bin/bash
# Test for nginx-reload-if-stale.sh, the script unmask-nginx-reload.timer runs:
# nothing without the daemon's .reload-needed flag, no reload while nginx -t
# fails, a reload through systemctl (nginx -s reload without systemd) when it
# passes, no second reload within ten minutes, no reload -- a journal line
# asking for a restart -- while the master maps a replaced shared library,
# none while another nginx is being built or while the fail-safe has the
# module out that the running nginx still has, and never a restart.
#
# The script is run for real against a throwaway directory, with a PATH that
# holds recording stand-ins for nginx, systemctl and logger, and a file in
# place of the master's /proc/<pid>/maps.  No root, no nginx.
#
# Run: bash rpm/scripts/nginx-reload-if-stale_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$DIR/nginx-reload-if-stale.sh"
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
check() { # <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=\"$2\" got=\"$3\")"; fi
}

# new_root <nginx -t exit code> <with systemd: 1/0>
new_root() {
    T=$(mktemp -d)
    mkdir -p "$T/stub" "$T/nginx"
    : > "$T/calls.log"
    stub() { # <name> [body]
        printf '#!/bin/sh\necho "%s $*" >> "%s/calls.log"\n%s\n' "$1" "$T" "${2:-exit 0}" > "$T/stub/$1"
        chmod +x "$T/stub/$1"
    }
    stub nginx "case \"\$1\" in -t) exit $1 ;; esac; exit 0"
    stub systemctl
    stub logger
    SYSTEMD=$2
    # The master's memory map as a healthy nginx shows it: a library in use
    # and the shared-memory zones, which every nginx maps as a deleted
    # /dev/zero and which must never read as a replaced library.
    cat > "$T/maps" <<'MAPS'
7f0000000000-7f0000021000 r--p 00000000 fd:00 1234 /usr/lib64/libc.so.6
7f0000100000-7f0000200000 rw-s 00000000 00:01 5678 /dev/zero (deleted)
7f0000300000-7f0000301000 rw-p 00000000 00:00 0
MAPS
}
# run: the script with the throwaway root; systemd is detected through
# /run/systemd/system, which the test cannot create, so the no-systemd case
# is the one a developer machine without it gives, and the systemd case is
# asserted on the command the script picks when the directory is there.
run() {
    # The stand-ins first, then the system's own tools -- not /usr/sbin, so a
    # real nginx there is not found where the test removed the stand-in.
    PATH="$T/stub:/usr/bin:/bin" UNMASK_NGINX_DIR="$T/nginx" UNMASK_RELOAD_MIN=10 UNMASK_NGINX_MAPS="$T/maps" sh "$SCRIPT" >"$T/out" 2>&1
    echo $?
}
called() { grep -c "$1" "$T/calls.log"; }
# The reload commands alone: the journal lines say "reloaded" too.
reloads() { grep -cE '^(systemctl reload nginx|nginx -s reload)$' "$T/calls.log"; }
restarts() { grep -cE '^(systemctl restart|nginx -s (stop|quit))' "$T/calls.log"; }
has_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }

# --- 1. no flag: nothing happens, nothing is logged -------------------------
new_root 0 1
check "no flag: exit 0" 0 "$(run)"
check "no flag: nginx not called" 0 "$(called '^nginx')"
check "no flag: nothing logged" 0 "$(called '^logger')"
rm -rf "$T"

# --- 2. flag, nginx -t fails: no reload, exit 1, one journal line -----------
new_root 1 1
echo "0123456789ab" > "$T/nginx/.reload-needed"
check "nginx -t fails: exit 1" 1 "$(run)"
check "nginx -t fails: nginx -t was run" 1 "$(called '^nginx -t')"
check "nginx -t fails: no reload" 0 "$(reloads)"
check "nginx -t fails: one journal line" 1 "$(called '^logger')"
check "nginx -t fails: the line names the render" 1 "$(grep -c '0123456789ab' "$T/calls.log")"
check "nginx -t fails: the flag is left for the daemon" 1 "$([ -f "$T/nginx/.reload-needed" ] && echo 1 || echo 0)"
rm -rf "$T"

# --- 3. flag, nginx -t passes: one reload, never a restart ------------------
new_root 0 1
echo "0123456789ab" > "$T/nginx/.reload-needed"
check "nginx -t passes: exit 0" 0 "$(run)"
if has_systemd; then
    check "nginx -t passes: systemctl reload nginx" 1 "$(called '^systemctl reload nginx$')"
    check "nginx -t passes: not nginx -s reload under systemd" 0 "$(called '^nginx -s reload')"
else
    check "nginx -t passes: nginx -s reload (no systemd here)" 1 "$(called '^nginx -s reload$')"
fi
check "nginx -t passes: no restart" 0 "$(called 'restart')"
check "nginx -t passes: one reload" 1 "$(reloads)"
check "nginx -t passes: one journal line" 1 "$(called '^logger')"
check "nginx -t passes: the flag is left for the daemon to clear" 1 "$([ -f "$T/nginx/.reload-needed" ] && echo 1 || echo 0)"
stamp="$T/nginx/.last-reload"
check "nginx -t passes: the time of the reload is kept beside the rendered files" 1 "$([ -f "$stamp" ] && echo 1 || echo 0)"
# A regular file in the daemon's runtime directory keeps systemd from starting
# the daemon again on a host with SELinux enforcing.
check "the script names no file in /run/unmask" 0 "$(grep -v '^[[:space:]]*#' "$SCRIPT" | grep -c '/run/unmask')"

# --- 4. a second run within ten minutes waits ------------------------------
check "within ten minutes: exit 0" 0 "$(run)"
check "within ten minutes: no second reload" 1 "$(reloads)"
check "within ten minutes: says so once" 2 "$(called '^logger')"

# --- 5. ten minutes later the reload happens again -------------------------
# Eleven minutes back, as seconds since the epoch: the one spelling GNU touch
# and busybox touch both read ("-11 minutes" is GNU's alone).
touch -d "@$(( $(date +%s) - 660 ))" "$stamp"
check "ten minutes later: exit 0" 0 "$(run)"
check "ten minutes later: a second reload" 2 "$(reloads)"
# The stamp outlasts a boot.  One from a clock that ran ahead must not hold the
# reloads up until that time comes.
touch -d "@$(( $(date +%s) + 86400 ))" "$stamp"
check "a stamp a day ahead: exit 0" 0 "$(run)"
check "a stamp a day ahead: reloaded all the same" 3 "$(reloads)"
check "... and the stamp is of today again" 1 "$([ "$(stat -c %Y "$stamp")" -le "$(date +%s)" ] && echo 1 || echo 0)"
rm -rf "$T"

# --- 6. the master maps a replaced library: no reload, a restart is asked for
new_root 0 1
echo "0123456789ab" > "$T/nginx/.reload-needed"
cat >> "$T/maps" <<'MAPS'
7f0000400000-7f0000410000 r-xp 00000000 fd:00 999 /usr/lib64/libbrotlienc.so.1.0.9 (deleted)
7f0000500000-7f0000510000 r--p 00000000 fd:00 998 /usr/lib64/libbrotlienc.so.1.0.9 (deleted)
MAPS
check "replaced library: exit 1" 1 "$(run)"
check "replaced library: no reload" 0 "$(reloads)"
check "replaced library: no restart either" 0 "$(restarts)"
check "replaced library: nginx -t not run" 0 "$(called '^nginx -t')"
check "replaced library: one journal line" 1 "$(called '^logger')"
check "replaced library: the line names the render" 1 "$(grep -c '0123456789ab' "$T/calls.log")"
check "replaced library: the line names the library, once" 1 "$(grep -c 'libbrotlienc.so.1.0.9' "$T/calls.log")"
check "replaced library: the line asks for a restart" 1 "$(grep -c 'restart nginx instead' "$T/calls.log")"
if [ -d /run/systemd/system ]; then named=1; else named=0; fi
check "replaced library: ... with systemctl where systemd runs the host, and only there" "$named" "$(grep -c 'systemctl restart nginx' "$T/calls.log")"
check "replaced library: the flag is left for the daemon" 1 "$([ -f "$T/nginx/.reload-needed" ] && echo 1 || echo 0)"
rm -rf "$T"

# --- 7. no nginx on the host: nothing to reload, exit 0 --------------------
new_root 0 1
rm -f "$T/stub/nginx"
echo "0123456789ab" > "$T/nginx/.reload-needed"
if PATH="/usr/bin:/bin" command -v nginx >/dev/null 2>&1; then
    pass "no nginx: skipped (this host has nginx in /usr/bin)"
else
    check "no nginx: exit 0" 0 "$(run)"
    check "no nginx: no reload" 0 "$(reloads)"
    check "no nginx: one journal line" 1 "$(called '^logger')"
fi
rm -rf "$T"

# --- 8. another nginx is being built: the configuration on disk is for its test
new_root 0 1
echo "0123456789ab" > "$T/nginx/.reload-needed"
printf 'reason: x\ninert: x\nbuilding: /opt/nginx/src\n' > "$T/nginx/.native-failsafe"
check "a build: exit 0" 0 "$(run)"
check "a build: no reload" 0 "$(reloads)"
check "a build: nginx -t not run" 0 "$(called '^nginx -t')"
check "a build: one journal line" 1 "$(called '^logger')"
check "a build: the flag is left" 1 "$([ -f "$T/nginx/.reload-needed" ] && echo 1 || echo 0)"
# A marker nobody took away: the build is long over.
touch -d "@$(( $(date +%s) - 5460 ))" "$T/nginx/.native-failsafe"
check "a build's marker of 91 minutes ago, nginx without the module: reloaded" "0 1" "$(run) $(reloads)"
rm -rf "$T"
# The fail-safe's own marker does not hold a reload back where the nginx that
# is running has no module: there is nothing it could lose.
new_root 0 1
echo "0123456789ab" > "$T/nginx/.reload-needed"
printf 'reason: x\ninert: x\n' > "$T/nginx/.native-failsafe"
check "the fail-safe's marker, nginx without the module: reloaded" "0 1" "$(run) $(reloads)"
rm -rf "$T"

# --- 9. the fail-safe took the module out, and nginx still has it loaded -----
# The configuration on disk is the one without unmask.  A reload would end the
# protection, and so would the restart that a replaced library is answered
# with -- the fail-safe removes the module's file, so the map calls it deleted.
for how in "" " (deleted)"; do
    n="the fail-safe, nginx has the module$how"
    new_root 0 1
    echo "0123456789ab" > "$T/nginx/.reload-needed"
    printf 'reason: x\n' > "$T/nginx/.native-failsafe"
    echo "7f0000400000-7f0000410000 r-xp 00000000 fd:00 999 /usr/lib64/nginx/modules/ngx_http_unmask_module.so$how" >> "$T/maps"
    check "$n: exit 1" 1 "$(run)"
    check "$n: no reload" 0 "$(reloads)"
    check "$n: no restart, and none asked for" 0 "$(called 'restart')"
    check "$n: one journal line" 1 "$(called '^logger')"
    check "$n: the line names the render" 1 "$(grep -c '0123456789ab' "$T/calls.log")"
    check "$n: the line says why" 1 "$(grep -c 'still has the module and protects the sites: not reloaded' "$T/calls.log")"
    check "$n: the flag is left" 1 "$([ -f "$T/nginx/.reload-needed" ] && echo 1 || echo 0)"
    # A build's marker that nobody took away is the same state.
    printf 'reason: x\ninert: x\nbuilding: /opt/nginx/src\n' > "$T/nginx/.native-failsafe"
    touch -d "@$(( $(date +%s) - 5460 ))" "$T/nginx/.native-failsafe"
    check "$n, by a build's marker of 91 minutes ago: not reloaded" "1 0" "$(run) $(reloads)"
    # The cause is out of the way and the module is back: the reload is made.
    rm -f "$T/nginx/.native-failsafe"
    sed '/ngx_http_unmask_module/d' "$T/maps" > "$T/maps.new"
    echo "7f0000400000-7f0000410000 r-xp 00000000 fd:00 999 /usr/lib64/nginx/modules/ngx_http_unmask_module.so" >> "$T/maps.new"
    mv "$T/maps.new" "$T/maps"
    check "$n, the module back: reloaded" "0 1" "$(run) $(reloads)"
    rm -rf "$T"
done

# --- the stamp is not written through a link --------------------------------
# The stamp's directory is the unmask user's.  A symbolic link left at its
# name had this script -- root, on its timer -- empty the file the link
# named.
new_root 0 1
printf '0123456789ab\n' > "$T/nginx/.reload-needed"
printf 'a file of root\n' > "$T/victim"
ln -s "$T/victim" "$T/nginx/.last-reload"
touch -h -d '2020-01-01' "$T/nginx/.last-reload" 2>/dev/null; touch -d '2020-01-01' "$T/victim"
check "a link at the stamp: exit 0" 0 "$(run)"
check "a link at the stamp: nginx was reloaded" 1 "$(reloads)"
check "a link at the stamp: the file it named is as it was" "a file of root" "$(cat "$T/victim")"
check "a link at the stamp: the stamp is a file in the link's place" file \
      "$([ -f "$T/nginx/.last-reload" ] && [ ! -L "$T/nginx/.last-reload" ] && echo file || echo other)"
left=""
for f in "$T/nginx"/.last-reload.*; do [ -e "$f" ] && left="$left $f"; done
check "a link at the stamp: nothing temporary is left" "" "$left"
# ... and it is the stamp: a second render inside the interval waits.
printf 'ba9876543210\n' > "$T/nginx/.reload-needed"
: > "$T/calls.log"
check "the stamp holds the next reload back: exit 0" 0 "$(run)"
check "the stamp holds the next reload back: no reload" 0 "$(reloads)"
rm -rf "$T"

echo "nginx-reload-if-stale: $fails failure(s)"
exit $fails
