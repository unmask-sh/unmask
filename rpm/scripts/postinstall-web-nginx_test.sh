#!/bin/bash
# Test for unmask-web-nginx's package scripts: the SELinux runtime-label
# drop-in across an install, an upgrade and a removal
# (postinstall-web-nginx.sh, postremove-web-nginx.sh), and the setup banner.
#
# On an SELinux host without semanage, nginx (httpd_t) can write the daemon's
# log socket only while /run/unmask carries httpd_var_run_t.  systemd recreates
# that directory on every start of unmask.service (RuntimeDirectory=), so a
# drop-in re-applies the label after each start.  Three things an install
# cannot show you until it is too late to matter:
#
#   - This package never restarts the daemon.  The unmask package restarts it
#     once in the same transaction; a second restart from here killed that
#     start part way, with any schema update it was applying.
#   - The drop-in survives an upgrade.  rpm runs the OLD package's postremove
#     after the NEW package's postinstall, and a postremove that removed the
#     drop-in whatever its arguments said deleted what the postinstall had
#     just written: the label was gone from the daemon's next start.
#   - An upgrade that finds the drop-in as it should be leaves it alone.
#
# And the setup banner -- forty lines, with the setup token -- comes only
# while the setup is still to be done, and shows the token where the unmask
# package writes it.  It used to come on every upgrade, after everything the
# unmask package had printed, and never found the token.
#
# And the warning for forward-auth, removed in 0.1.62: every install and
# upgrade names the files of nginx's configuration that still use it -- the
# daemon now lets every request through them -- and an install that finds
# none, or cannot read a file, says nothing and ends well.
#
# The scripts are run for real, against a throwaway root: copies with their
# absolute paths pointed into a temporary directory, and a PATH that holds
# recording stand-ins for the commands they call.  No SELinux, no VM, no root.
#
# Run: bash rpm/scripts/postinstall-web-nginx_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
check() { # <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=\"$2\" got=\"$3\")"; fi
}

# new_root <getenforce answer> <extra tools: "semanage", "chcon"> <systemd version>
# A throwaway root in $T, with the scripts copied in and pointed at it.
new_root() {
    local enforce="$1" tools="$2" sdver="$3" c p
    T=$(mktemp -d)
    mkdir -p "$T/stub" "$T/tools" "$T/etc/unmask" "$T/etc/nginx/conf.d" "$T/var/lib/unmask/nginx" \
             "$T/run/unmask" "$T/etc/systemd/system" "$T/usr/share/unmask" "$T/modules"
    : > "$T/calls.log"
    : > "$T/etc/nginx/nginx.conf"
    printf 'server:\n  port: 9477\n' > "$T/etc/unmask/config.yml"
    # stub <name> [body]: records "name args" and runs body (default: exit 0).
    stub() {
        printf '#!/bin/sh\necho "%s $*" >> "%s/calls.log"\n%s\n' "$1" "$T" "${2:-exit 0}" > "$T/stub/$1"
        chmod +x "$T/stub/$1"
    }
    stub getenforce "echo $enforce"
    stub getsebool 'echo "httpd_can_network_connect --> on"'
    stub setsebool
    stub restorecon
    stub hostname 'echo test-host'
    stub systemctl "case \"\$1\" in --version) echo 'systemd $sdver (test)' ;; esac; exit 0"
    # --conf-path as every distribution's nginx names it: without it the
    # scripts take the nginx for a self-built one and leave /etc/nginx alone
    # (nginx-layout).
    stub nginx "case \"\$1\" in -V) echo 'configure arguments: --conf-path=$T/etc/nginx/nginx.conf --modules-path=$T/modules --with-http_realip_module' >&2 ;; esac; exit 0"
    for c in $tools; do stub "$c"; done
    # What the scripts need from the system, and nothing else: no real
    # systemctl, chcon or semanage may be reachable from here.
    for c in awk cat grep sed ln rm rmdir mkdir chmod dirname tr head readlink sort mktemp mv; do
        p=$(command -v "$c") && ln -s "$p" "$T/tools/$c"
    done
    for s in postinstall-web-nginx.sh postremove-web-nginx.sh; do
        sed -e "s|/var/lib/unmask|$T/var/lib/unmask|g" \
            -e "s|/etc/nginx|$T/etc/nginx|g" \
            -e "s|/etc/unmask|$T/etc/unmask|g" \
            -e "s|/etc/systemd/system|$T/etc/systemd/system|g" \
            -e "s|/run/unmask|$T/run/unmask|g" \
            -e "s|/run/nginx|$T/run/nginx|g" \
            -e "s|/run/systemd/system|$T/run/systemd/system|g" \
            -e "s|/etc/selinux|$T/etc/selinux|g" \
            -e "s|/usr/share/unmask|$T/usr/share/unmask|g" \
            -e "s|/lib/apk|$T/lib/apk|g" \
            -e "s|:/usr/local/sbin:/usr/local/bin|:$T/usr/local/sbin:$T/usr/local/bin|" \
            "$DIR/$s" > "$T/$s"
    done
    DROPIN="$T/etc/systemd/system/unmask.service.d/10-unmask-selinux-runtime.conf"
}
# The package's postinstall / postremove, as the package manager calls them.
post()   { : > "$T/calls.log"; PATH="$T/stub:$T/tools" /bin/sh "$T/postinstall-web-nginx.sh" "$@" > "$T/out" 2>&1; }
postrm() { : > "$T/calls.log"; PATH="$T/stub:$T/tools" /bin/sh "$T/postremove-web-nginx.sh" "$@" > "$T/out" 2>&1; }

restarts() { grep -cE '^systemctl (restart|try-restart|start|reload-or-restart|condrestart|try-reload-or-restart) unmask' "$T/calls.log"; }
reloads()  { grep -c '^systemctl daemon-reload' "$T/calls.log"; }
called()   { grep -cE "$1" "$T/calls.log"; }
has_dropin() { [ -f "$DROPIN" ] && grep -q '^ExecStartPost=+' "$DROPIN" && echo yes || echo no; }

# --- an rpm install, then an upgrade, of a host without semanage -------------
new_root Enforcing chcon 252
post 1
check "install: the running daemon's directory is labelled now" 1 "$(called "^chcon -R -t httpd_var_run_t $T/run/unmask\$")"
check "install: the drop-in is written" yes "$(has_dropin)"
check "install: systemd is told about it" 1 "$(reloads)"
check "install: the daemon is not restarted (the label is already on)" 0 "$(restarts)"
cp "$DROPIN" "$T/dropin.written"

# The upgrade, in rpm's order: the new package's postinstall, then the old
# package's postremove with $1 = 1.  Since the unmask package's postinstall the
# timer has run the old script once more, which left its file in the daemon's
# runtime directory.
: > "$T/run/unmask/.last-nginx-reload"; : > "$T/run/unmask/log.sock"
post 2
check "upgrade: the old timer's file is out of the daemon's runtime directory, the socket is not" "log.sock" "$(ls -A "$T/run/unmask")"
check "upgrade: the daemon is not restarted" 0 "$(restarts)"
check "upgrade: a drop-in already as it should be is not rewritten (no daemon-reload)" 0 "$(reloads)"
if [ "$(cat "$DROPIN")" = "$(cat "$T/dropin.written")" ]; then pass "upgrade: the drop-in is unchanged"; else fail "upgrade: the drop-in is unchanged"; fi
postrm 1
check "upgrade: the old package's postremove leaves the drop-in in place" yes "$(has_dropin)"
check "upgrade: the old package's postremove does not reload systemd" 0 "$(reloads)"
check "upgrade: ...nor restart the daemon" 0 "$(restarts)"
# It used to end every upgrade with "snippet removed.  remember to: sudo nginx
# -s reload" -- of a snippet that was still there.
check "upgrade: ...and has nothing to say about a removal" "" "$(cat "$T/out")"

# The same on Debian: the old package's postrm is called with "upgrade".
postrm upgrade
check "deb upgrade: the drop-in stays" yes "$(has_dropin)"

# Removal: rpm $1 = 0.
postrm 0
check "rpm erase: the drop-in is removed" no "$(has_dropin)"
check "rpm erase: systemd is told" 1 "$(reloads)"
check "rpm erase: the emptied drop-in directory is removed" no "$([ -d "$T/etc/systemd/system/unmask.service.d" ] && echo yes || echo no)"
# What the removal leaves is uninstall_test.sh's; here, that it asks nginx and
# leaves it alone.
check "rpm erase: nginx -t is run, and its answer printed" "1 1" "$(called '^nginx -t$') $(grep -c "unmask-web-nginx: 'nginx -t' passes." "$T/out")"
check "rpm erase: nginx is not reloaded" 0 "$(called '^nginx -s|^systemctl .*nginx')"
rm -rf "$T"

# --- a drop-in from an earlier version is brought up to date ---------------------
new_root Enforcing chcon 252
mkdir -p "$(dirname "$DROPIN")"
printf '[Service]\nExecStartPost=+/bin/true\n' > "$DROPIN"
post 2
check "outdated drop-in: rewritten" 1 "$(grep -c 'chcon -R -t httpd_var_run_t' "$DROPIN")"
check "outdated drop-in: systemd is told" 1 "$(reloads)"
check "outdated drop-in: the daemon is not restarted" 0 "$(restarts)"
rm -rf "$T"

# --- dpkg purge removes it too ------------------------------------------------
new_root Enforcing chcon 252
post configure
postrm purge
check "dpkg purge: the drop-in is removed" no "$(has_dropin)"
rm -rf "$T"

# --- semanage available: the policy rule replaces the drop-in -------------------
new_root Enforcing "semanage chcon" 252
mkdir -p "$(dirname "$DROPIN")"
printf '[Service]\nExecStartPost=+/bin/true\n' > "$DROPIN"
post 2
check "semanage: the fcontext rule is added" 1 "$(called '^semanage fcontext -a -t httpd_var_run_t ')"
check "semanage: the running daemon's directory is relabelled" 1 "$(called "^restorecon -RF $T/run/unmask\$")"
check "semanage: an earlier chcon drop-in is removed" no "$([ -f "$DROPIN" ] && echo yes || echo no)"
check "semanage: systemd is told the drop-in went" 1 "$(reloads)"
check "semanage: the daemon is not restarted" 0 "$(restarts)"
post 2
check "semanage, again: nothing to tell systemd" 0 "$(reloads)"
rm -rf "$T"

# RHEL 7 to 9 take no rule for /run (their policy holds it to be /var/run), and
# one for /var/run.  The refusal was thrown away, and the run said that semanage
# was missing -- on a host whose operator had just installed it, as told.
RULES='$T/etc/selinux/targeted/contexts/files/file_contexts.local'
new_root Enforcing chcon 219
stub semanage 'case "$*" in *" /var"*) ;; *) echo "ValueError: File spec conflicts with equivalency rule" >&2; exit 1 ;; esac
[ "$2" = -a ] && printf "%s    system_u:object_r:httpd_var_run_t:s0\n" "$5" >> '"$(eval echo "$RULES")"'
exit 0'
mkdir -p "$(dirname "$(eval echo "$RULES")")"
post 1
check "a policy that takes no rule for /run: the one for /var/run is made" 1 "$(called '^semanage fcontext -a -t httpd_var_run_t /var')"
check "... and the directory labelled from it, without chcon" "1 0" "$(called "^restorecon -RF $T/run/unmask\$") $(called '^chcon ')"
check "... which the run says, and nothing of a missing semanage" "1 0" "$(grep -c 'SELinux fcontext httpd_var_run_t set' "$T/out") $(grep -c 'semanage' "$T/out")"
post 2
check "... an upgrade finds the rule, and leaves the policy alone" "0 1" "$(called '^semanage ') $(called "^restorecon -RF $T/run/unmask\$")"
postrm 1
check "... the old package's postremove leaves it" 0 "$(called '^semanage ')"
postrm 0
check "... an erase takes it out, in the spelling it has" "1 1" "$(called '^semanage ') $(called '^semanage fcontext -d /var')"
rm -rf "$T"

# One that takes neither: labelled by hand, and nobody is sent to install what
# is there.
new_root Enforcing chcon 252
stub semanage 'exit 1'
post 1
check "a policy that takes no rule at all: chcon and the drop-in" "1 yes" "$(called '^chcon -R -t httpd_var_run_t ') $(has_dropin)"
check "... which says so, and does not ask for semanage" "1 0" "$(grep -c 'semanage takes no rule for' "$T/out") $(grep -c 'policycoreutils' "$T/out")"
postrm 0
check "... with no rule made, an erase asks semanage nothing" 0 "$(called '^semanage ')"
rm -rf "$T"

# --- systemd too old for ExecStartPost=+ (RHEL 7) --------------------------------
new_root Enforcing chcon 219
post 2
check "systemd 219: the directory is labelled now" 1 "$(called '^chcon -R -t httpd_var_run_t ')"
check "systemd 219: no drop-in (it cannot be expressed)" no "$(has_dropin)"
check "systemd 219: the operator is told the label will not last" 1 "$(grep -c 'systemd is too old for the drop-in' "$T/out")"
check "systemd 219: the daemon is not restarted" 0 "$(restarts)"
rm -rf "$T"

# --- SELinux not enforcing: nothing of this happens -----------------------------
new_root Permissive chcon 252
post 1
check "permissive: no relabel" 0 "$(called '^chcon ')"
check "permissive: no drop-in" no "$(has_dropin)"
check "permissive: systemd is not touched" 0 "$(called '^systemctl ')"
rm -rf "$T"

# --- the setup banner ----------------------------------------------------------
new_root Permissive "" 252
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
post 1
check "a new install: the setup banner" 1 "$(grep -c 'unmask — initial setup' "$T/out")"
check "a new install: the token, from where the unmask package writes it" 1 "$(grep -c 'Setup token:       f00dfacecafe' "$T/out")"
rm -f "$T/var/lib/unmask/.setup-token"
post 2
check "an upgrade after the setup: no banner" 0 "$(grep -c 'initial setup' "$T/out")"
check "an upgrade after the setup: the script still ends well" 0 "$(grep -c 'nginx -t. did NOT pass' "$T/out")"
printf 'legacytoken\n' > "$T/etc/unmask/.setup-token"
post 2
check "a token at the pre-0.1.9 path: the banner, with it" 1 "$(grep -c 'Setup token:       legacytoken' "$T/out")"
rm -rf "$T"

# The banner's [2] asks for a restart of unmask: the command of the host's
# init system.  It named systemctl on every host.  (The stand-in systemctl is
# always on PATH; systemd runs the host only where its directory is.)
new_root Permissive "" 252
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
mkdir -p "$T/run/systemd/system"
post 1
check "the banner where systemd runs the host: systemctl" 1 "$(grep -c '^        sudo systemctl restart unmask$' "$T/out")"
rm -rf "$T/run/systemd/system"
stub rc-service
post 1
check "the banner on OpenRC: rc-service" "1 0" "$(grep -c '^        sudo rc-service unmask restart$' "$T/out") $(grep -c 'systemctl restart' "$T/out")"
rm -f "$T/stub/rc-service"
post 1
check "the banner with no init system: no command, the way is named" "1 0" "$(grep -c '^        then restart unmask, the way it was started on this host$' "$T/out") $(grep -c 'sudo [a-z-]* *[a-z]* *restart' "$T/out")"
rm -rf "$T"

# --- what the script says nginx is left to do -----------------------------------
# It reloads nothing and restarts nothing.  It names the reload when its run
# changed what nginx reads -- nginx's own dump of its configuration (nginx -T),
# before and after -- and when that cannot be had.  A restart is the module's
# matter, and unmask-plugin-nginx's to ask for: its placer knows whether the
# module file changed.  The lines used to read "apply when you choose: sudo
# nginx -s reload (config), or sudo service nginx restart (REQUIRED to load a
# new plugin .so)" on every install and upgrade, most of which change nothing
# nginx reads and no module; and "symlinked" came each time, for links that
# had been there since the install.
#
# reading_nginx: an nginx that writes its configuration out -- nginx.conf and
# what conf.d holds, the way a distribution's nginx.conf includes it -- and the
# cksum the script takes of that.
reading_nginx() {
    stub nginx "case \"\$1\" in
    -V) echo 'configure arguments: --conf-path=$T/etc/nginx/nginx.conf --modules-path=$T/modules --with-http_realip_module' >&2 ;;
    -T) for f in $T/etc/nginx/nginx.conf $T/etc/nginx/conf.d/*.conf; do
            [ -f \"\$f\" ] && { echo \"# configuration file \$f:\"; cat \"\$f\"; }
        done ;;
esac
exit 0"
    ln -s "$(command -v cksum)" "$T/tools/cksum"
}
said()      { grep -c "$1" "$T/out"; }
RELOAD_LINE='apply when you choose:  sudo nginx -s reload$'
UNCHANGED_LINE="^unmask-web-nginx: 'nginx -t' OK -- this package changed nothing nginx reads; nginx NOT touched\\.\$"
IN_PLACE_LINE="nginx integration in place, 'nginx -t' OK -- nginx NOT reloaded\\.\$"

new_root Permissive "" 252
reading_nginx
post 1
check "an install: the links are made, and said" "2 yes yes" \
      "$(said '^unmask-web-nginx: symlinked ') $([ -L "$T/etc/nginx/conf.d/00-unmask-upstream.conf" ] && echo yes || echo no) $([ -L "$T/etc/nginx/conf.d/zz-unmask-fa-lbtrust.conf" ] && echo yes || echo no)"
check "an install: the reload is named, for when the operator chooses" "1 1 0" \
      "$(said "$IN_PLACE_LINE") $(said "$RELOAD_LINE") $(said "$UNCHANGED_LINE")"
check "an install: no restart is asked for" "0 0" "$(said 'REQUIRED') $(grep -ci 'restart' "$T/out")"
check "an install: nginx is not reloaded" 0 "$(called '^nginx -s|^systemctl .*nginx')"

# The upgrade that changes nothing nginx reads: nothing to apply, and said so.
post 2
check "an upgrade that changes nothing: the script says so, and names no reload" "1 0 0" \
      "$(said "$UNCHANGED_LINE") $(said "$RELOAD_LINE") $(said "$IN_PLACE_LINE")"
check "an upgrade that changes nothing: no link is reported as made" 0 "$(said 'symlinked')"
check "an upgrade that changes nothing: no restart is asked for" "0 0" "$(said 'REQUIRED') $(grep -ci 'restart' "$T/out")"
check "an upgrade that changes nothing: nginx is not reloaded" 0 "$(called '^nginx -s|^systemctl .*nginx')"
# nginx -T is nginx -t with the configuration written out: asked before and
# after, and the test is not run a third time by itself.
check "an upgrade that changes nothing: nginx is asked twice, for what it reads" "2 0" "$(called '^nginx -T$') $(called '^nginx -t$')"

# The unmask package has rendered something new a moment earlier, and nginx has
# yet to load it: both readings of what nginx reads have it already, and these
# are the last lines of the upgrade.
: > "$T/var/lib/unmask/nginx/.reload-needed"
post 2
check "an upgrade whose render waits for a reload: the reload is named" "1 1 0" \
      "$(said "$IN_PLACE_LINE") $(said "$RELOAD_LINE") $(said "$UNCHANGED_LINE")"
rm "$T/var/lib/unmask/nginx/.reload-needed"

# An upgrade that has a link to make again: that one is said, and the reload.
rm -f "$T/etc/nginx/conf.d/00-unmask-upstream.conf"
post 2
check "an upgrade that wires a link again: the link is said, and only that one" "1 1" \
      "$(said '^unmask-web-nginx: symlinked .*/00-unmask-upstream.conf -> ') $(said 'symlinked')"
check "an upgrade that wires a link again: the reload is named" "1 1 0" \
      "$(said "$IN_PLACE_LINE") $(said "$RELOAD_LINE") $(said "$UNCHANGED_LINE")"
# A link left by an install before the files moved to /var/lib/unmask/nginx
# is pointed at where they are now.
ln -sfn "$T/etc/unmask/upstream.conf" "$T/etc/nginx/conf.d/00-unmask-upstream.conf"
post 2
check "a link to the old place: pointed at the new one, said, and the reload named" "$T/var/lib/unmask/nginx/upstream.conf 1 1" \
      "$(readlink "$T/etc/nginx/conf.d/00-unmask-upstream.conf") $(said '^unmask-web-nginx: symlinked .*/00-unmask-upstream.conf -> ') $(said "$RELOAD_LINE")"

# With unmask-plugin-nginx installed, the line says whose word a restart is --
# under a reload that is named, and not where there is nothing to apply.
mkdir -p "$T/usr/share/unmask/plugin"
printf '#!/bin/sh\nexit 0\n' > "$T/usr/share/unmask/plugin/place-module.sh"
ln -s "$(command -v sh)" "$T/tools/sh"
post 2
check "with the plugin package, nothing changed: no word about a restart" "1 0 0" \
      "$(said "$UNCHANGED_LINE") $(said 'a restart instead') $(grep -ci 'restart' "$T/out")"
rm -f "$T/etc/nginx/conf.d/zz-unmask-fa-lbtrust.conf"
post 2
check "with the plugin package, a link made again: a restart is the placer's to ask for, and is not required here" "1 1 0" \
      "$(said "$RELOAD_LINE") $(said 'a restart instead, where unmask-plugin-nginx says its module file changed') $(said 'REQUIRED')"
# The placer's check took the module out: nginx -t passes for the lack of it,
# and the reload that would otherwise be named is what ends the protection of
# an nginx that still has it loaded.
printf '#!/bin/sh\necho "the placer ran: $*"\nexit 1\n' > "$T/usr/share/unmask/plugin/place-module.sh"
for state in "nothing changed" "a link made again"; do
    [ "$state" = "nothing changed" ] || rm -f "$T/etc/nginx/conf.d/zz-unmask-fa-lbtrust.conf"
    post 2; rc=$?
    check "the placer leaves nginx without the module, $state: the script ends well, and the placer was asked" "0 1" "$rc $(said 'the placer ran: --verify')"
    check "the placer leaves nginx without the module, $state: it says so, and names doctor" "1 1" \
          "$(said "'nginx -t' OK, WITHOUT unmask (the fail-safe has it out") $(said "'unmask doctor' names the cause")"
    check "the placer leaves nginx without the module, $state: no reload, no restart, nothing in place" "0 0 0 0" \
          "$(said "$RELOAD_LINE") $(said 'a restart instead') $(said "$IN_PLACE_LINE") $(said "$UNCHANGED_LINE")"
done
# One that the module kills is to be restarted, which the placer has said.
printf '#!/bin/sh\nexit 3\n' > "$T/usr/share/unmask/plugin/place-module.sh"
post 2; rc=$?
check "the placer asks for a restart: the last line does not advise against it" "0 1 1 0 0" \
      "$rc $(said "'nginx -t' OK, WITHOUT unmask (the fail-safe has it out") $(said 'restart nginx now, as said above') $(said 'before nginx is reloaded or restarted') $(said "$RELOAD_LINE")"
# ... nor where nginx -t fails, for a reason of the host's own on top.
stub nginx "case \"\$1\" in
    -V) echo 'configure arguments: --conf-path=$T/etc/nginx/nginx.conf --modules-path=$T/modules --with-http_realip_module' >&2 ;;
    *) echo 'nginx: [emerg] unknown directive \"typo\"' >&2; exit 1 ;;
esac"
for out in 1 3 0; do
    printf '#!/bin/sh\nexit %s\n' "$out" > "$T/usr/share/unmask/plugin/place-module.sh"
    post 2; rc=$?
    check "nginx -t fails, and the placer ends in $out: said, and the reload is named only with the module in" "0 1 $((out == 0)) $((out != 0))" \
          "$rc $(said "'nginx -t' did NOT pass") $(said "then 'sudo nginx -s reload'") $(said 'fix both before nginx is reloaded or restarted')"
done
rm -rf "$T"

# Where nginx cannot say what it reads, the script cannot tell that nothing
# changed, and names the reload as it always did.
#   - no cksum on the host, the harness's own state:
new_root Permissive "" 252
post 1
post 2
check "no cksum: an upgrade names the reload" "1 1 0" "$(said "$IN_PLACE_LINE") $(said "$RELOAD_LINE") $(said "$UNCHANGED_LINE")"
check "no cksum: no restart is asked for" "0 0" "$(said 'REQUIRED') $(grep -ci 'restart' "$T/out")"
rm -rf "$T"
#   - an nginx that writes nothing out (one that did not load its
#     configuration, or one from before nginx -T): the test alone decides.
new_root Permissive "" 252
ln -s "$(command -v cksum)" "$T/tools/cksum"
post 1
post 2
check "nginx writes nothing out: an upgrade names the reload" "1 1 0" "$(said "$IN_PLACE_LINE") $(said "$RELOAD_LINE") $(said "$UNCHANGED_LINE")"
check "nginx writes nothing out: the test is run by itself" 1 "$(called '^nginx -t$')"
rm -rf "$T"

# --- the banner names the include that works on this host ----------------------
# Without the module: the native module is what to install, and the gateway
# container is what the banner names for an nginx that cannot load one.  The
# forward-auth include, offered in that place until 0.1.60, is not.
new_root Permissive "" 252
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
post 1
check "no module: [1] is the native module" 1 "$(grep -c '\[1\] Recommended — the native nginx module' "$T/out")"
check "no module: the native include is named" 1 "$(grep -c "include $T/var/lib/unmask/nginx/server.inc;" "$T/out")"
check "no module: the forward-auth includes are not offered" 0 "$(grep -c "/etc/unmask/forward-auth/" "$T/out")"
check "no module: the gateway container is named instead" 1 "$(grep -c 'https://unmask.sh/install/#gateway' "$T/out")"
check "no module: the protect line is the native one" 1 "$(grep -c "include $T/var/lib/unmask/nginx/protect.inc;  # fires" "$T/out")"
rm -rf "$T"
# With the module (unmask-plugin-nginx placed its .so): the native include is
# [1], and forward-auth is not named.
new_root Permissive "" 252
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
: > "$T/modules/ngx_http_unmask_module.so"
post 1
check "module: [1] adds the native include" 1 "$(grep -c '\[1\] Recommended — add 1 line' "$T/out")"
check "module: the native include comes first" 1 "$(grep -c "^            include $T/var/lib/unmask/nginx/server.inc;" "$T/out")"
check "module: the forward-auth includes are not offered" 0 "$(grep -c "/etc/unmask/forward-auth/" "$T/out")"
check "module: the protect line is the native one" 1 "$(grep -c "include $T/var/lib/unmask/nginx/protect.inc;  # fires" "$T/out")"
check "module: no line calls forward-auth recommended" 0 "$(grep -c 'Recommended.*forward-auth' "$T/out")"
rm -rf "$T"

# --- a host without nginx ----------------------------------------------------
# The rpm and deb packages install none, so the script meets this state: it
# wires where a packaged nginx reads, says so, and claims nothing about a
# module it has no nginx to look in for.
new_root Permissive "" 252
rm -f "$T/stub/nginx"
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
post 1; rc=$?
check "no nginx: the script ends well" 0 "$rc"
check "no nginx: it says so" 1 "$(grep -c 'unmask-web-nginx: no nginx command on this host yet' "$T/out")"
check "no nginx: the upstream is wired where a packaged nginx reads it" "$T/var/lib/unmask/nginx/upstream.conf" "$(readlink "$T/etc/nginx/conf.d/00-unmask-upstream.conf" 2>/dev/null)"
check "no nginx: http.inc is left unwired (nothing loads the module yet)" no "$([ -e "$T/etc/nginx/conf.d/00-unmask.conf" ] && echo yes || echo no)"
check "no nginx: nothing is said about a missing plugin" 0 "$(grep -c 'native plugin not installed' "$T/out")"
check "no nginx: the banner says what [1] waits for" 1 "$(grep -c 'No nginx command on this host yet' "$T/out")"
check "no nginx, no plugin: [1] is the native module" 1 "$(grep -c '\[1\] Recommended — the native nginx module' "$T/out")"
rm -rf "$T"
# With unmask-plugin-nginx installed (its placer is there) the module follows
# the nginx, so the native include is the one the banner names.
new_root Permissive "" 252
rm -f "$T/stub/nginx"
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
mkdir -p "$T/usr/share/unmask/plugin" && : > "$T/usr/share/unmask/plugin/place-module.sh"
post 1; rc=$?
check "no nginx, plugin installed: the script ends well" 0 "$rc"
check "no nginx, plugin installed: [1] adds the native include" 1 "$(grep -c '\[1\] Recommended — add 1 line' "$T/out")"
check "no nginx, plugin installed: the protect line is the native one" 1 "$(grep -c "include $T/var/lib/unmask/nginx/protect.inc;  # fires" "$T/out")"
rm -rf "$T"
# An nginx built by hand, linked into /usr/local/sbin: not on the PATH apt
# and rpm give this script, and found all the same.
new_root Permissive "" 252
mkdir -p "$T/usr/local/sbin" && mv "$T/stub/nginx" "$T/usr/local/sbin/nginx"
post 1; rc=$?
check "nginx only in /usr/local/sbin: found, and asked" "0 0 1" "$rc $(grep -ci 'no nginx command on this host' "$T/out") $(called '^nginx -V' | awk '{print ($1>0)?1:0}')"
rm -rf "$T"
# --- an nginx built without the realip module --------------------------------
# What this package wires reads $realip_remote_addr; that nginx would not load
# its configuration with it included.  Nothing is wired, what an earlier run
# wired goes, and the output says which option the nginx lacks.
new_root Permissive "" 252
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
post 1
check "with the realip module: the upstream and the LB gate are wired" "yes yes" "$([ -L "$T/etc/nginx/conf.d/00-unmask-upstream.conf" ] && echo yes || echo no) $([ -L "$T/etc/nginx/conf.d/zz-unmask-fa-lbtrust.conf" ] && echo yes || echo no)"
stub nginx "case \"\$1\" in -V) echo 'configure arguments: --conf-path=$T/etc/nginx/nginx.conf --modules-path=$T/modules' >&2 ;; esac; exit 0"
: > "$T/modules/ngx_http_unmask_module.so"
post 2; rc=$?
check "no realip module: the script ends well" 0 "$rc"
check "no realip module: what was wired is taken out" "no no no" "$([ -e "$T/etc/nginx/conf.d/00-unmask-upstream.conf" ] && echo yes || echo no) $([ -e "$T/etc/nginx/conf.d/zz-unmask-fa-lbtrust.conf" ] && echo yes || echo no) $([ -e "$T/etc/nginx/conf.d/00-unmask.conf" ] && echo yes || echo no)"
check "no realip module: it says which option the nginx lacks" 1 "$(grep -c 'built without --with-http_realip_module' "$T/out")"
check "no realip module: nothing calls the configuration ready" 0 "$(grep -c "'nginx -t' OK" "$T/out")"
check "no realip module: the banner says what [1] waits for" 1 "$(grep -c 'cannot read unmask.s files yet' "$T/out")"
rm -rf "$T"
# With an nginx, the banner says nothing of the kind.
new_root Permissive "" 252
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
post 1
check "with an nginx: no word about a missing one" 0 "$(grep -ci 'no nginx command on this host' "$T/out")"
rm -rf "$T"

# --- the files it lays down are not written through a link ----------------------
# /var/lib/unmask/nginx is the unmask user's directory.  A symbolic link left
# there at a name this script fills had it -- root, at every install and
# upgrade -- write the default into the link's target, or create the target.
new_root Permissive "" 252
: > "$T/modules/ngx_http_unmask_module.so"      # the native plugin: http.inc is wired too
RD="$T/var/lib/unmask/nginx"
mkdir -p "$T/victims"
printf 'a file of root\n' > "$T/victims/held"
ln -s "$T/victims/held" "$RD/upstream.conf"                    # a link to a file that is there
ln -s "$T/victims/made" "$RD/forward-auth-lbtrust.conf"       # ... and two to files that are not
ln -s "$T/victims/made-too" "$RD/http.inc"
post 1
check "a link at upstream.conf: its target is left as it was" "a file of root" "$(cat "$T/victims/held")"
check "... and upstream.conf is the default, in a file of its own" "file 1" \
      "$([ -f "$RD/upstream.conf" ] && [ ! -L "$RD/upstream.conf" ] && echo file || echo other) $(grep -c 'upstream unmask_daemon' "$RD/upstream.conf")"
check "a dangling link at forward-auth-lbtrust.conf: its target is not created" no "$([ -e "$T/victims/made" ] && echo yes || echo no)"
check "... and the gate is the default, in a file of its own" "file 1" \
      "$([ -f "$RD/forward-auth-lbtrust.conf" ] && [ ! -L "$RD/forward-auth-lbtrust.conf" ] && echo file || echo other) $(grep -c 'unmask_fa_ja4' "$RD/forward-auth-lbtrust.conf")"
check "a dangling link at http.inc: its target is not created" no "$([ -e "$T/victims/made-too" ] && echo yes || echo no)"
check "... and http.inc is an empty file of its own" "file 0" \
      "$([ -f "$RD/http.inc" ] && [ ! -L "$RD/http.inc" ] && echo file || echo other) $(wc -c < "$RD/http.inc" | tr -d ' ')"
check "the files are readable by nginx" "644 644 644" \
      "$(stat -c %a "$RD/upstream.conf") $(stat -c %a "$RD/forward-auth-lbtrust.conf") $(stat -c %a "$RD/http.inc")"
left=""
for f in "$RD"/*.conf.?????? "$RD"/http.inc.??????; do [ -e "$f" ] && left="$left $f"; done
check "nothing temporary is left beside them" "" "$left"
# A second run finds the files it made and writes nothing.
before=$(ls -l --time-style=full-iso "$RD/upstream.conf" "$RD/forward-auth-lbtrust.conf" "$RD/http.inc")
post 2
check "an upgrade leaves the files it finds in place" "$before" "$(ls -l --time-style=full-iso "$RD/upstream.conf" "$RD/forward-auth-lbtrust.conf" "$RD/http.inc")"
rm -rf "$T"

# --- the files of nginx's configuration that still use forward-auth --------------
# forward-auth was removed in 0.1.62: the daemon lets every request through a
# configuration that still hands it its requests.  0.1.63 stopped shipping the
# include files, so such a configuration stops loading once the upgrade has
# removed them.  Every install and upgrade names the files nginx reads that use
# it -- an include of the files under /etc/unmask/forward-auth/, or an
# auth_request of the snippet's own -- and nothing else: not a comment, not a
# file nginx does not read, not the two packaged files themselves, which dpkg
# keeps until a purge (stand-ins below).
fa_named() { # the paths the warning lists, without $T
    sed -n '/WARNING -- forward-auth was removed/,/^  [^ ]/p' "$T/out" | sed -n 's/^    //p' |
        sed "s|$T||g" | tr '\n' ' ' | sed 's/ $//'
}
new_root Permissive "" 252
N="$T/etc/nginx"
mkdir -p "$T/etc/unmask/forward-auth" "$N/sites" "$N/sites-available"
echo "location = /_unmask/check { internal; proxy_pass http://unmask_daemon/unmask/api/check; }" > "$T/etc/unmask/forward-auth/server.inc"
echo "auth_request /_unmask/check;" > "$T/etc/unmask/forward-auth/protect.inc"
{ echo "events { }"; echo "http {"
  echo "    include $N/conf.d/*.conf;"
  echo "    include sites/*.conf;"                  # relative: read against nginx.conf's directory
  echo "}"; } > "$N/nginx.conf"
echo "server { include $T/var/lib/unmask/nginx/server.inc; location / { include $T/var/lib/unmask/nginx/protect.inc; } }" > "$N/conf.d/native.conf"
printf 'f00dfacecafe\n' > "$T/var/lib/unmask/.setup-token"
post 1; rc=$?
check "the module's includes only: the script ends well" 0 "$rc"
check "the module's includes only: no warning, no file named" "0 " "$(grep -c 'WARNING -- forward-auth' "$T/out") $(fa_named)"
# The packaged includes, a copy of the snippet, and lines that do not count.
{ echo "server {"; echo "    include $T/etc/unmask/forward-auth/server.inc;"
  echo "    location / { include \"$T/etc/unmask/forward-auth/protect.inc\"; }"; echo "}"; } > "$N/conf.d/fa.conf"
{ echo "server {"
  echo "    location = /_unmask/check { internal; proxy_pass http://unmask_backend/unmask/api/check; }"
  echo "    location / {"; printf '\tauth_request /_unmask/check;\n'; echo "    }"; echo "}"; } > "$N/sites/snippet.conf"
{ echo "server {"; echo "    # include $T/etc/unmask/forward-auth/protect.inc;"
  echo "    location / { proxy_pass http://127.0.0.1:8080; }   # auth_request /_unmask/check;"; echo "}"; } > "$N/sites/commented.conf"
{ echo "include $T/etc/unmask/forward-auth-lbtrust.conf;"            # the gateway's name for the LB gate
  echo "server { location / { auth_request /_unmask/check_elsewhere; } }"; } > "$N/sites/other.conf"
echo "server { include $T/etc/unmask/forward-auth/protect.inc; }" > "$N/sites-available/disabled.conf"     # nginx never reads it
post 2; rc=$?
check "forward-auth: the script ends well" 0 "$rc"
check "forward-auth: the warning, once" 1 "$(grep -c 'unmask-web-nginx: WARNING -- forward-auth was removed in unmask 0.1.62' "$T/out")"
check "forward-auth: named, what nginx reads that uses it -- and nothing else" \
      "/etc/nginx/conf.d/fa.conf /etc/nginx/sites/snippet.conf" "$(fa_named)"
fa_said() { sed -n '/WARNING -- forward-auth/,/UPGRADING.md has/p' "$T/out" | grep -c -e "$1"; }
check "forward-auth: it says what that means and where to go" "1 1 1" \
      "$(fa_said 'let through unchecked') $(fa_said 'https://unmask.sh/install/') $(fa_said 'nginx -t fails')"
check "forward-auth: before the setup banner, which still follows" "1 1" \
      "$(grep -c 'WARNING -- forward-auth' "$T/out") $(sed -n '/WARNING -- forward-auth/,$p' "$T/out" | grep -c 'unmask — initial setup')"
# A file or nginx.conf it cannot read: no error, no word, and the script ends
# well.  (Root reads every file whatever its mode, so not as root.)
if [ "$(id -u)" != 0 ]; then
    chmod 000 "$N/conf.d/fa.conf"
    post 2; rc=$?
    check "an unreadable file: the script ends well" 0 "$rc"
    check "an unreadable file: not named, and no error printed" "/etc/nginx/sites/snippet.conf 0" \
          "$(fa_named) $(grep -ci 'denied' "$T/out")"
    chmod 000 "$N/nginx.conf"
    post 2; rc=$?
    check "nginx.conf unreadable: the script ends well, with no warning and no error" "0 0 0" \
          "$rc $(grep -c 'WARNING -- forward-auth' "$T/out") $(grep -ci 'denied' "$T/out")"
    chmod 644 "$N/nginx.conf" "$N/conf.d/fa.conf"
else
    printf 'SKIP  %s\n' "unreadable files (root reads every file)"
fi
rm -rf "$T"

echo
if [ "$fails" -gt 0 ]; then
    echo "postinstall-web-nginx_test: $fails FAILED"
    exit 1
fi
echo "postinstall-web-nginx_test: all passed"
