#!/bin/bash
# Test for postinstall.sh: how it (re)starts the daemon, and the schema notice.
#
# Two things an install cannot show you until it is too late to matter:
#
#   - The daemon must be started ONCE.  It applies pending migrations when it
#     starts, so the old "start, then restart to be sure" began a slow
#     migration, killed it part way and began it again.
#   - When the new daemon is going to leave a schema update for the operator,
#     the upgrade has to say so, and as the LAST thing it prints.
#
# The script is run for real, against a throwaway root: a copy with its
# absolute paths pointed into a temporary directory, and a PATH that holds
# nothing but recording stand-ins for the commands it calls.  No VM, no root.
#
# Run: bash rpm/scripts/postinstall_test.sh
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
fails=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
check() { # <desc> <expected> <actual>
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected=\"$2\" got=\"$3\")"; fi
}

# run_case <init: systemd|openrc|sysvinit> <apk: 0|1> <notice text> <args...>
# Leaves $T/calls.log (one "command args" line per call) and $T/out.
run_case() {
    local init="$1" apk="$2" notice="$3"; shift 3
    T=$(mktemp -d)
    mkdir -p "$T/stub" "$T/tools" "$T/etc/unmask" "$T/var/lib/unmask/nginx" "$T/usr/share/unmask/init" "$T/etc/init.d" "$T/bin"
    : > "$T/calls.log"
    : > "$T/usr/share/unmask/init/unmask.sysv"
    cp "$DIR/../init.d/unmask.logrotate" "$T/usr/share/unmask/init/unmask.logrotate"
    # logrotate's directory is there on every init; only SysVinit gets a file.
    [ -n "${NO_LOGROTATE_DIR:-}" ] || mkdir -p "$T/etc/logrotate.d"
    : > "$T/usr/share/unmask/init/unmask.openrc"
    : > "$T/etc/unmask/config.yml"           # an upgrade: the config is there
    # ...and so are the files of the last render.
    for c in http server protect; do : > "$T/var/lib/unmask/nginx/$c.inc"; done
    # The commands the script may call, as stand-ins that record the call.
    local stubs="chown chmod getent hostname install runuser su"
    case "$init" in
        systemd)  stubs="$stubs systemctl"; mkdir -p "$T/run/systemd/system" "$T/etc/systemd/system" ;;
        openrc)   stubs="$stubs rc-service rc-update" ;;
        sysvinit) stubs="$stubs chkconfig service"; mkdir -p "$T/etc/rc.d/init.d" ;;
    esac
    [ "$apk" = 1 ] && mkdir -p "$T/lib/apk"
    local c
    for c in $stubs; do
        printf '#!/bin/sh\necho "%s $*" >> "%s/calls.log"\nexit 0\n' "$c" "$T" > "$T/stub/$c"
        chmod +x "$T/stub/$c"
    done
    # systemctl also answers --version, as the systemd of STUB_SYSTEMD_VER.
    if [ "$init" = systemd ]; then
        cat > "$T/stub/systemctl" <<STUB
#!/bin/sh
echo "systemctl \$*" >> "$T/calls.log"
if [ "\$1" = "--version" ] && [ -n "\${STUB_SYSTEMD_VER:-}" ]; then
    printf 'systemd %s (%s-1.el9)\n+PAM +AUDIT +SELINUX\n' "\$STUB_SYSTEMD_VER" "\$STUB_SYSTEMD_VER"
fi
# What systemd would find when it re-reads the unit, and when it restarts it.
case "\$1" in restart) $(command -v ls) -A "$T/run/unmask" > "$T/run.log" 2>/dev/null ;; esac
case "\$1" in daemon-reload|restart)
    if [ -f "$T/etc/systemd/system/unmask.service.d/20-log-handover.conf" ]; then echo "\$1 handover=yes" >> "$T/order.log"
    else echo "\$1 handover=no" >> "$T/order.log"; fi ;;
esac
exit 0
STUB
        chmod +x "$T/stub/systemctl"
    fi
    # The unmask binary: records the call, and answers `migrate -notice`.
    cat > "$T/bin/unmask" <<STUB
#!/bin/sh
echo "unmask \$*" >> "$T/calls.log"
case "\$*" in
    "migrate -notice"*) [ -n "\${STUB_NOTICE:-}" ] && printf '%s\n' "\$STUB_NOTICE" ;;
esac
exit 0
STUB
    chmod +x "$T/bin/unmask"
    # What the script needs from the system, and nothing else: no real
    # systemctl / service may be reachable from here.
    for c in head od tr cat mkdir cp ln rm sed grep mktemp mv dirname; do
        ln -s "$(command -v $c)" "$T/tools/$c"
    done
    sed -e "s|/usr/sbin/unmask|$T/bin/unmask|g" \
        -e "s|/usr/share/unmask|$T/usr/share/unmask|g" \
        -e "s|/etc/rc.d/init.d|$T/etc/rc.d/init.d|g" \
        -e "s|/etc/init.d|$T/etc/init.d|g" \
        -e "s|/etc/logrotate.d|$T/etc/logrotate.d|g" \
        -e "s|/etc/nginx|$T/etc/nginx|g" \
        -e "s|/etc/systemd/system|$T/etc/systemd/system|g" \
        -e "s|/etc/unmask|$T/etc/unmask|g" \
        -e "s|/var/lib/unmask|$T/var/lib/unmask|g" \
        -e "s|/run/systemd/system|$T/run/systemd/system|g" \
        -e "s|/run/unmask|$T/run/unmask|g" \
        -e "s|/lib/apk|$T/lib/apk|g" \
        -e "s|/sbin/openrc-run|$T/sbin/openrc-run|g" \
        "$DIR/postinstall.sh" > "$T/postinstall.sh"
    if [ -n "${PRE_DROPIN:-}" ]; then
        mkdir -p "$T/etc/systemd/system/unmask.service.d"
        printf '[Service]\nFileDescriptorStoreMax=1\n' > "$T/etc/systemd/system/unmask.service.d/20-log-handover.conf"
    fi
    # PRE_HOOK: shell to run in the throwaway root before the script does.
    if [ -n "${PRE_HOOK:-}" ]; then eval "$PRE_HOOK"; fi
    PATH="$T/stub:$T/tools" STUB_NOTICE="$notice" STUB_SYSTEMD_VER="${STUB_SYSTEMD_VER:-}" \
        /bin/sh "$T/postinstall.sh" "$@" > "$T/out" 2>&1
}

# How many calls start or restart the daemon.
starts() {
    grep -cE '^(systemctl (restart|start|try-restart|enable --now) unmask|rc-service unmask (restart|start)|service unmask (restart|start|condrestart))' "$T/calls.log"
}
called() { grep -cE "$1" "$T/calls.log"; }

NOTICE='unmask: a database update is waiting and was NOT applied automatically:'

# --- the daemon is started once, on every init system and every kind of run --
run_case systemd 0 "" 1
check "systemd, rpm fresh install: started once" 1 "$(starts)"
check "systemd, rpm fresh install: enabled for boot" 1 "$(called '^systemctl enable unmask.service$')"
check "systemd, rpm fresh install: a restart, which also starts a stopped unit" 1 "$(called '^systemctl restart unmask.service$')"
check "the data directory lets nginx's worker pass through (0751)" 1 "$(called "^chmod 0751 $T/var/lib/unmask$")"
rm -rf "$T"

run_case systemd 0 "" 2
check "systemd, rpm upgrade: started once" 1 "$(starts)"
check "systemd, rpm upgrade: not re-enabled (the operator may have disabled it)" 0 "$(called '^systemctl enable')"
check "systemd, rpm upgrade: the data directory is made passable too" 1 "$(called "^chmod 0751 $T/var/lib/unmask$")"
# http.inc carries the key behind every pass.  It used to go to 0644 with the
# other rendered files and back to 0640 in the next command: readable by every
# local user for the moment in between, on every upgrade.
check "http.inc is never made world-readable, not even in passing" 0 "$(called '^chmod 0644 .*/http\.inc')"
check "http.inc is kept at 0640" 1 "$(called "^chmod 0640 $T/var/lib/unmask/nginx/http.inc$")"
check "the other rendered files go to 0644, one by one" "1 1" "$(called "^chmod 0644 $T/var/lib/unmask/nginx/server.inc$") $(called "^chmod 0644 $T/var/lib/unmask/nginx/protect.inc$")"
rm -rf "$T"

run_case systemd 0 "" configure
check "systemd, deb fresh install: started once" 1 "$(starts)"
check "systemd, deb fresh install: enabled for boot" 1 "$(called '^systemctl enable unmask.service$')"
rm -rf "$T"

run_case systemd 0 "" configure 0.1.47-1
check "systemd, deb upgrade: started once" 1 "$(starts)"
check "systemd, deb upgrade: not re-enabled" 0 "$(called '^systemctl enable')"
rm -rf "$T"

# A deb removed and installed again is configured like an upgrade -- dpkg
# passes the version it had -- and the removal disabled the unit.  The mark
# preremove.sh left says so (preremove_test.sh has that half): the unit is
# enabled again, and the mark goes.
PRE_HOOK='mkdir -p "$T/etc/systemd/system/unmask.service.d" && : > "$T/etc/systemd/system/unmask.service.d/.disabled-by-remove"' \
    run_case systemd 0 "" configure 0.1.47-1
check "systemd, deb reinstall after a remove: enabled for boot again" 1 "$(called '^systemctl enable unmask.service$')"
check "systemd, deb reinstall after a remove: started once" 1 "$(starts)"
check "systemd, deb reinstall after a remove: the mark is taken away" no "$([ -e "$T/etc/systemd/system/unmask.service.d/.disabled-by-remove" ] && echo yes || echo no)"
rm -rf "$T"

# Into an image that is being built, or a chroot: systemctl is there and
# systemd does not run.  The unit was left as it came, and what booted from
# the image had an nginx with the module and no daemon behind it.
IMAGE='rm -rf "$T/run/systemd"'
for how in "rpm 1" "deb configure"; do
    set -- $how; kind=$1; shift
    PRE_HOOK="$IMAGE" STUB_SYSTEMD_VER=252 run_case systemd 0 "" "$@"
    check "an image, $kind: the unit is enabled for the first boot" 1 "$(called '^systemctl enable unmask.service$')"
    check "an image, $kind: nothing is started, and no systemd is told anything" "0 0" "$(starts) $(called '^systemctl daemon-reload')"
    check "an image, $kind: the drop-ins are written, the group of the unit file reset in them" "1 yes" \
        "$(grep -cx 'SupplementaryGroups=' "$T/etc/systemd/system/unmask.service.d/10-group.conf") $([ -f "$T/etc/systemd/system/unmask.service.d/20-log-handover.conf" ] && echo yes || echo no)"
    check "an image, $kind: it says when the daemon starts" 1 "$(grep -c 'Its unit is enabled: it starts when what is being set up here boots' "$T/out")"
    rm -rf "$T"
done
PRE_HOOK="$IMAGE" run_case systemd 0 "" 2
check "an image, an upgrade: not re-enabled" 0 "$(called '^systemctl enable')"
rm -rf "$T"
PRE_HOOK="$IMAGE"'; rm -f "$T/etc/unmask/config.yml"; sed -i "s|^case|case \"\$1\" in config-init) : > $T/etc/unmask/config.yml ;; esac\ncase|" "$T/bin/unmask"' run_case systemd 0 "" 1
check "an image: it says whose secrets are in it" 1 "$(grep -c 'every host that boots from the image has the same' "$T/out")"
check "an image: and how each host gets a setup token of its own" 1 "$(grep -c "Without $T/var/lib/unmask/.setup-token in the image" "$T/out")"
rm -rf "$T"
# RHEL 7 and 8 have chkconfig beside systemd: in a chroot they were taken for a
# SysVinit host, and the two files put there for one stayed after the removal.
PRE_HOOK="$IMAGE"'; mkdir -p "$T/etc/rc.d/init.d"; cp "$T/stub/systemctl" "$T/stub/chkconfig"; cp "$T/stub/systemctl" "$T/stub/service"' run_case systemd 0 "" 1
check "an image with chkconfig in it: systemd's, all the same" "1 no no" \
    "$(called '^systemctl enable unmask.service$') $([ -e "$T/etc/rc.d/init.d/unmask" ] && echo yes || echo no) $([ -e "$T/etc/logrotate.d/unmask" ] && echo yes || echo no)"
rm -rf "$T"

run_case systemd 1 "" 0.1.48-r1
check "systemd on Alpine: started once" 1 "$(starts)"
check "systemd on Alpine: enabled (on every run there)" 1 "$(called '^systemctl enable unmask.service$')"
rm -rf "$T"

# apk-tools on another distribution: apk's directory is there, and it is rpm
# that runs the script.  An upgrade enabled the unit again and made a new setup
# token.
run_case systemd 1 "" 2
check "rpm upgrade on a host with apk-tools: not re-enabled, no new setup token" "0 no" \
    "$(called '^systemctl enable') $([ -e "$T/var/lib/unmask/.setup-token" ] && echo yes || echo no)"
rm -rf "$T"

# The same on a dpkg host.  There the prerm of the version that is replaced has
# run a moment before; up to 0.1.64-rc2 it disabled the unit on such a host at
# every upgrade, and the daemon was gone after the next boot.
DPKG='printf "#!/bin/sh\necho \"dpkg \$*\" >> $T/calls.log\ncase \"\$1 \$3 \$4\" in \"--compare-versions lt 0.1.64-0.3\") case \"\$2\" in 0.1.[1-5]*|0.1.6[0-3]*|0.1.64-0.[12].*) exit 0 ;; esac ;; esac\nexit 1\n" > "$T/stub/dpkg"; chmod +x "$T/stub/dpkg"'
for v in 0.1.63-1 0.1.64-0.2.rc2; do
    PRE_HOOK="$DPKG" run_case systemd 1 "" configure "$v"
    check "deb upgrade from $v on a host with apk-tools: enabled again, no new setup token" "1 1 no" \
        "$(called '^systemctl enable unmask.service$') $(starts) $([ -e "$T/var/lib/unmask/.setup-token" ] && echo yes || echo no)"
    rm -rf "$T"
done
PRE_HOOK="$DPKG" run_case systemd 1 "" configure 0.1.64-0.3.rc3
check "deb upgrade from a version whose prerm leaves it alone: not re-enabled" 0 "$(called '^systemctl enable')"
rm -rf "$T"
PRE_HOOK="$DPKG" run_case systemd 0 "" configure 0.1.63-1
check "deb upgrade on a host without apk-tools: not re-enabled" 0 "$(called '^systemctl enable')"
rm -rf "$T"

run_case openrc 1 "" 0.1.48-r1
check "OpenRC, apk: started once" 1 "$(starts)"
check "OpenRC, apk: a restart, not a start (a start leaves the old binary running on an upgrade)" 1 "$(called '^rc-service unmask restart$')"
check "OpenRC, apk: added to the default runlevel" 1 "$(called '^rc-update add unmask default$')"
rm -rf "$T"

run_case sysvinit 0 "" 1
check "SysVinit, rpm fresh install: started once" 1 "$(starts)"
check "SysVinit, rpm fresh install: registered for boot" 1 "$(called '^chkconfig unmask on$')"
rm -rf "$T"

run_case sysvinit 0 "" 2
check "SysVinit, rpm upgrade: started once" 1 "$(starts)"
check "SysVinit, rpm upgrade: a restart (brings up a daemon a prior remove stopped)" 1 "$(called '^service unmask restart$')"
[ -f "$T/etc/rc.d/init.d/unmask" ] && pass "SysVinit: the init script is installed" || fail "SysVinit: the init script is installed"
rm -rf "$T"

# --- the log's rotation on SysVinit -----------------------------------------
# The init script appends the daemon's output to /var/log/unmask.log, and no
# package file rotated it.  postinstall puts the rotation in place once.
run_case sysvinit 0 "" 1
check "SysVinit: the log's rotation is installed" yes "$(cmp -s "$T/etc/logrotate.d/unmask" "$DIR/../init.d/unmask.logrotate" && echo yes || echo no)"
grep -q '^    copytruncate$' "$T/etc/logrotate.d/unmask" && pass "SysVinit: the rotation empties the log in place (the daemon cannot reopen it)" || fail "SysVinit: the rotation empties the log in place"
grep -qE '^[[:space:]]*postrotate' "$T/etc/logrotate.d/unmask" && fail "SysVinit: the rotation signals nothing" || pass "SysVinit: the rotation signals nothing"
rm -rf "$T"

PRE_HOOK='printf "# kept by the operator\n" > "$T/etc/logrotate.d/unmask"' run_case sysvinit 0 "" 2
check "SysVinit upgrade: a rotation file already there is left as it is" "# kept by the operator" "$(cat "$T/etc/logrotate.d/unmask")"
rm -rf "$T"

NO_LOGROTATE_DIR=1 run_case sysvinit 0 "" 1
check "SysVinit without logrotate: nothing is created, and the install goes on" "no 1" "$([ -e "$T/etc/logrotate.d" ] && echo yes || echo no) $(starts)"
rm -rf "$T"

run_case systemd 0 "" 1
check "systemd: no rotation file (the journal has the output)" no "$([ -e "$T/etc/logrotate.d/unmask" ] && echo yes || echo no)"
rm -rf "$T"
run_case openrc 1 "" 0.1.57-r0
check "OpenRC: no rotation file (syslog has the output)" no "$([ -e "$T/etc/logrotate.d/unmask" ] && echo yes || echo no)"
rm -rf "$T"

# --- the daemon in nginx's group, where the init system reads /etc/group ------
# systemd is told the group in the unit's drop-in.  OpenRC and SysVinit give
# a service the groups its user has in /etc/group, and the package never made
# unmask a member of nginx's: the daemon could not share its access-log
# socket with the workers by group and opened it to every local user.
#
# Stand-ins for a case, made from its PRE_HOOK: one that records its call,
# one that prints, one that fails.
stub_rec()  { printf '#!/bin/sh\necho "%s $*" >> "%s/calls.log"\nexit 0\n' "$1" "$T" > "$T/stub/$1"; chmod +x "$T/stub/$1"; }
stub_say()  { printf '#!/bin/sh\necho "%s"\n' "$2" > "$T/stub/$1"; chmod +x "$T/stub/$1"; }
# stub_id <the groups unmask is in> [<the primary group of any other user>]
stub_id()   { printf '#!/bin/sh\ncase "$*" in "-Gn unmask") echo "%s" ;; -gn*) echo "%s" ;; esac\n' "$1" "${2:-}" > "$T/stub/id"; chmod +x "$T/stub/id"; }
stub_fail() { printf '#!/bin/sh\nexit 2\n' > "$T/stub/$1"; chmod +x "$T/stub/$1"; }
line_of() { grep -nE "$1" "$T/calls.log" | head -1 | cut -d: -f1; }

PRE_HOOK='stub_rec usermod; stub_id "unmask"' run_case sysvinit 0 "" 1
check "SysVinit: the unmask user is added to nginx's group" 1 "$(called '^usermod -a -G nginx unmask$')"
[ "$(line_of '^usermod ')" -lt "$(line_of '^service unmask (restart|start)$')" ] 2>/dev/null \
    && pass "SysVinit: ...before the daemon is started" || fail "SysVinit: ...before the daemon is started"
rm -rf "$T"

PRE_HOOK='stub_rec usermod; stub_id "unmask nginx"' run_case sysvinit 0 "" 2
check "SysVinit upgrade, already a member: nothing is changed" 0 "$(called '^usermod ')"
rm -rf "$T"

# shadow's usermod refuses (an old one without -a), gpasswd does it.
PRE_HOOK='stub_fail usermod; stub_rec gpasswd; stub_id "unmask"' run_case sysvinit 0 "" 1
check "SysVinit, usermod refuses: gpasswd adds the member" 1 "$(called '^gpasswd -a unmask nginx$')"
rm -rf "$T"

# Alpine: busybox has neither; its addgroup takes a user and a group.
PRE_HOOK='stub_rec addgroup; stub_id "unmask"' run_case openrc 1 "" 0.1.57-r0
check "OpenRC, apk: busybox addgroup adds the member" 1 "$(called '^addgroup unmask nginx$')"
[ "$(line_of '^addgroup ')" -lt "$(line_of '^rc-service unmask (restart|start)$')" ] 2>/dev/null \
    && pass "OpenRC: ...before the daemon is started" || fail "OpenRC: ...before the daemon is started"
rm -rf "$T"

PRE_HOOK='stub_rec usermod; stub_rec addgroup; stub_rec gpasswd; stub_id "unmask"' run_case systemd 0 "" 1
check "systemd: no membership is written (the unit's drop-in names the group)" 0 "$(called '^(usermod|addgroup|gpasswd) ')"
grep -q '^SupplementaryGroups=nginx$' "$T/etc/systemd/system/unmask.service.d/10-group.conf" \
    && pass "systemd: the drop-in still names the group" || fail "systemd: the drop-in still names the group"
rm -rf "$T"

# The group is the one nginx.conf's `user` runs the workers in, where it says.
PRE_HOOK='stub_rec usermod; stub_id "unmask" "web"; mkdir -p "$T/etc/nginx"; printf "user www web;\nevents { }\n" > "$T/etc/nginx/nginx.conf"' run_case sysvinit 0 "" 1
check "SysVinit: the group nginx.conf's user line names is the one joined" 1 "$(called '^usermod -a -G web unmask$')"
rm -rf "$T"

# No web server on the host yet: no group to join, and nothing to say.
PRE_HOOK='stub_fail getent; stub_rec usermod; stub_id "unmask"' run_case sysvinit 0 "" 1
check "SysVinit, no web server group on the host: nothing is called" 0 "$(called '^usermod ')"
check "...and nothing is said about it" 0 "$(grep -c 'could not be added' "$T/out")"
check "...and the daemon is started as before" 1 "$(starts)"
rm -rf "$T"

# No tool that can do it: said, and the install goes on.
PRE_HOOK='stub_id "unmask"' run_case sysvinit 0 "" 1
check "SysVinit, no tool to add a member: said once" 1 "$(grep -c "could not be added to the 'nginx' group" "$T/out")"
check "...and the daemon is started all the same" 1 "$(starts)"
rm -rf "$T"

# --- nginx's access-log socket over a restart (the handover drop-in) --------
# The drop-in keeps the socket in systemd's store over a restart.  A systemd
# older than 236 cannot drop a stale socket from the store (FDSTOREREMOVE), so
# there it is not written -- and one left by an earlier run is taken away: a
# stale socket would hold nginx's workers unread.  It must be in place before
# systemd re-reads the unit and before the daemon is restarted, or the start
# that follows the install would not have it.
HO=etc/systemd/system/unmask.service.d/20-log-handover.conf
order() { tr '\n' ' ' < "$T/order.log" 2>/dev/null | sed 's/ $//'; }

STUB_SYSTEMD_VER=252 run_case systemd 0 "" 2
check "systemd 252: the handover drop-in is written" yes "$([ -f "$T/$HO" ] && echo yes || echo no)"
check "systemd 252: it lets the daemon store the socket" 2 "$(grep -cxE 'NotifyAccess=exec|FileDescriptorStoreMax=1' "$T/$HO" 2>/dev/null)"
# Before every start: a binary without the daemon's marker is not handed the
# kept socket.  The command must end in an `exec` of systemd-notify (so that
# it is the unit's control process, the one NotifyAccess=exec listens to), be
# allowed to fail (-), and name the socket as the daemon stores it.
check "systemd 252: a binary without the handover is not handed the socket" 1 "$(grep -cxE "ExecStartPre=-/bin/sh -c 'grep -q UNMASK_LOG_HANDOVER [^ ]*/unmask \|\| exec systemd-notify FDSTOREREMOVE=1 FDNAME=nginxlog'" "$T/$HO" 2>/dev/null)"
# (This run's root moves the binary; the script itself names the one the unit starts.)
check "the check reads the binary the unit starts" 1 "$(grep -c "grep -q UNMASK_LOG_HANDOVER /usr/sbin/unmask || exec systemd-notify" "$DIR/postinstall.sh")"
check "the unit starts that binary" 1 "$(grep -cx 'ExecStart=/usr/sbin/unmask serve' "$DIR/../unmask.service")"
check "systemd 252: it keeps the directory the socket is bound in" 1 "$(grep -cx 'RuntimeDirectoryPreserve=restart' "$T/$HO" 2>/dev/null)"
check "systemd 252: it tells the daemon so" 1 "$(grep -cx 'Environment=UNMASK_LOG_HANDOVER=1' "$T/$HO" 2>/dev/null)"
check "systemd 252: in place when the unit is re-read, and when the daemon is restarted" "daemon-reload handover=yes restart handover=yes" "$(order)"
check "systemd 252: still started once" 1 "$(starts)"
rm -rf "$T"

# Regular files that earlier versions left beside the log socket.  With SELinux
# enforcing, systemd cannot start the daemon again while one is there (it gives
# the directory's content to the unit's user first), so they go before the
# restart.  A lock bears its socket's name, and that is the operator's to choose.
# The socket stays, and so do this version's lock, a directory, and a file that
# is not unmask's.
left() { tr '\n' ' ' < "$T/run.log" 2>/dev/null | sed 's/ $//'; }
STUB_SYSTEMD_VER=252 PRE_HOOK='mkdir -p "$T/run/unmask"; for f in log.sock .serve.lock log.sock.lock mine.sock.lock .last-nginx-reload note.txt; do : > "$T/run/unmask/$f"; done' run_case systemd 0 "" 2
check "files of earlier versions beside the log socket: gone when the daemon is restarted" "log.sock note.txt" "$(left)"
rm -rf "$T"
STUB_SYSTEMD_VER=252 PRE_HOOK='mkdir -p "$T/run/unmask/log.sock.lock/123"; : > "$T/run/unmask/log.sock"' run_case systemd 0 "" 2
check "the lock of the running daemon, a directory: left to it" "log.sock log.sock.lock" "$(left)"
check "... without a word" 0 "$(grep -c 'log.sock.lock' "$T/out")"
rm -rf "$T"

STUB_SYSTEMD_VER=236 run_case systemd 0 "" configure 0.1.48-1
check "systemd 236 (the first with FDSTOREREMOVE), deb upgrade: the drop-in is written" yes "$([ -f "$T/$HO" ] && echo yes || echo no)"
rm -rf "$T"

STUB_SYSTEMD_VER=235 run_case systemd 0 "" 2
check "systemd 235: one short of it, no drop-in" no "$([ -f "$T/$HO" ] && echo yes || echo no)"
rm -rf "$T"

STUB_SYSTEMD_VER=219 run_case systemd 0 "" 2
check "systemd 219 (CentOS 7): no handover drop-in" no "$([ -f "$T/$HO" ] && echo yes || echo no)"
check "systemd 219: the unit is re-read and the daemon restarted without it" "daemon-reload handover=no restart handover=no" "$(order)"
rm -rf "$T"

# A drop-in from an earlier run, on a systemd that turns out too old for it
# (or whose version cannot be read): taken away before the unit is re-read.
PRE_DROPIN=1 STUB_SYSTEMD_VER=219 run_case systemd 0 "" 2
check "a drop-in left on a systemd too old for it is removed" no "$([ -f "$T/$HO" ] && echo yes || echo no)"
check "... before the unit is re-read" "daemon-reload handover=no restart handover=no" "$(order)"
rm -rf "$T"

PRE_DROPIN=1 STUB_SYSTEMD_VER= run_case systemd 0 "" 2
check "a systemd whose version cannot be read: no drop-in" no "$([ -f "$T/$HO" ] && echo yes || echo no)"
rm -rf "$T"

# --- the schema notice ------------------------------------------------------
run_case systemd 0 "$NOTICE" 2
check "the notice is asked for once" 1 "$(called '^unmask migrate -notice ')"
check "the notice is the last thing printed" "$NOTICE" "$(grep -v '^$' "$T/out" | tail -1)"
# Worked out BEFORE the restart: after it, this would compete with the
# starting daemon for the database.
n_notice=$(grep -n '^unmask migrate -notice' "$T/calls.log" | head -1 | cut -d: -f1)
n_start=$(grep -n '^systemctl restart unmask' "$T/calls.log" | head -1 | cut -d: -f1)
if [ -n "$n_notice" ] && [ -n "$n_start" ] && [ "$n_notice" -lt "$n_start" ]; then
    pass "the notice is worked out before the daemon is restarted"
else
    fail "the notice is worked out before the daemon is restarted (notice at call $n_notice, restart at call $n_start)"
fi
rm -rf "$T"

run_case systemd 0 "" 2
check "nothing waiting: nothing about it is printed" 0 "$(grep -c 'database update' "$T/out")"
check "nothing waiting: the run still ends on the usual last line" "unmask: install complete (init: systemd)." "$(grep -v '^$' "$T/out" | tail -1)"
rm -rf "$T"

run_case sysvinit 0 "$NOTICE" 2
check "SysVinit: the notice is the last thing printed" "$NOTICE" "$(grep -v '^$' "$T/out" | tail -1)"
rm -rf "$T"

# --- the steps for the nginx side, while the setup is still to be done --------
# "next steps (= on the nginx side) ... 4. nginx -t && systemctl reload nginx"
# and "after saving, run systemctl reload nginx to apply" are for an install
# that is being set up: the setup token is there until the wizard has been
# completed.  They used to end every upgrade too -- under a render that had
# just said whether anything was left for nginx to apply, on a host whose
# nginx had been wired since the install.
steps()  { echo "$(grep -c 'next steps (= on the nginx side)' "$T/out") $(grep -c '^    4\. nginx -t && ' "$T/out") $(grep -c 'after saving, run ' "$T/out")"; }
ending() { grep -v '^$' "$T/out" | tail -1; }

run_case systemd 0 "" 1
check "rpm fresh install: the steps for the nginx side" "1 1 1" "$(steps)"
check "rpm fresh install: the reload is systemd's" 1 "$(grep -c '^    4\. nginx -t && systemctl reload nginx$' "$T/out")"
rm -rf "$T"

run_case systemd 0 "" 2
check "rpm upgrade of an install that is set up: no steps" "0 0 0" "$(steps)"
check "rpm upgrade of an install that is set up: nothing asks for a reload or a restart of nginx" 0 "$(grep -ciE 'reload|restart' "$T/out")"
check "rpm upgrade of an install that is set up: it still says it is done" "unmask: install complete (init: systemd)." "$(ending)"
rm -rf "$T"

# An upgrade in the middle of the setup: the token of the first install is
# still there, and so are the steps.
PRE_HOOK='printf "f00dfacecafe\n" > "$T/var/lib/unmask/.setup-token"' run_case systemd 0 "" 2
check "rpm upgrade before the setup is done: the steps" "1 1 1" "$(steps)"
check "rpm upgrade before the setup is done: the token is not made again" "f00dfacecafe" "$(cat "$T/var/lib/unmask/.setup-token")"
rm -rf "$T"
# ...at the place an install before 0.1.9 left it, too.
PRE_HOOK='printf "0ldt0ken\n" > "$T/etc/unmask/.setup-token"' run_case systemd 0 "" 2
check "rpm upgrade, a token at the pre-0.1.9 path: the steps" "1 1 1" "$(steps)"
rm -rf "$T"

run_case systemd 0 "" configure
check "deb fresh install: the steps" "1 1 1" "$(steps)"
rm -rf "$T"
run_case systemd 0 "" configure 0.1.47-1
check "deb upgrade of an install that is set up: no steps" "0 0 0" "$(steps)"
rm -rf "$T"

run_case sysvinit 0 "" 1
check "SysVinit fresh install: the steps, with its own reload" "1 1 1 1" "$(steps) $(grep -c '^    4\. nginx -t && service nginx reload$' "$T/out")"
rm -rf "$T"
run_case sysvinit 0 "" 2
check "SysVinit upgrade of an install that is set up: no steps" "0 0 0" "$(steps)"
check "SysVinit upgrade of an install that is set up: it still says it is done" "unmask: install complete (init: sysvinit)." "$(ending)"
rm -rf "$T"

# --- the setup token, and the wizard's banner, on an install only -------------
# A package manager says which of the two a run is: rpm with 1 or 2, dpkg
# with the version that was there as the second argument of `configure`, and
# apk the same way -- its post-upgrade script is given `<new version> <old
# version>`, its post-install script the new version alone.  The script took
# every run on Alpine for an install.  An upgrade of an install that had been
# set up (the setup deletes the token) minted a setup token again and printed
# the wizard's banner and the steps, and unmask-web-nginx its own banner after
# them, at every `apk upgrade`.
wizard()    { grep -c 'unmask install — initial setup wizard' "$T/out"; }
has_token() { [ -f "$T/var/lib/unmask/.setup-token" ] && echo yes || echo no; }

run_case openrc 1 "" 0.1.48-r1
check "apk install: a setup token, the wizard's banner, the steps" "yes 1 / 1 1 0" "$(has_token) $(wizard) / $(steps)"
rm -rf "$T"
run_case openrc 1 "" 0.1.49-r1 0.1.48-r1
check "apk upgrade of an install that is set up: no token, no banner, no steps" "no 0 / 0 0 0" "$(has_token) $(wizard) / $(steps)"
check "apk upgrade of an install that is set up: the daemon is restarted all the same" 1 "$(called '^rc-service unmask restart$')"
rm -rf "$T"
PRE_HOOK='printf "f00dfacecafe\n" > "$T/var/lib/unmask/.setup-token"' run_case openrc 1 "" 0.1.49-r1 0.1.48-r1
check "apk upgrade before the setup is done: the token stays as it is, and the steps come" "f00dfacecafe 0 / 1 1 0" "$(cat "$T/var/lib/unmask/.setup-token") $(wizard) / $(steps)"
rm -rf "$T"
# The same on the other two, which always told them apart.
run_case systemd 0 "" 1
check "rpm install: a setup token and the wizard's banner" "yes 1" "$(has_token) $(wizard)"
rm -rf "$T"
run_case systemd 0 "" 2
check "rpm upgrade of an install that is set up: no token, no banner" "no 0" "$(has_token) $(wizard)"
rm -rf "$T"
run_case systemd 0 "" configure
check "deb install: a setup token and the wizard's banner" "yes 1" "$(has_token) $(wizard)"
rm -rf "$T"
run_case systemd 0 "" configure 0.1.47-1
check "deb upgrade of an install that is set up: no token, no banner" "no 0" "$(has_token) $(wizard)"
rm -rf "$T"

# --- the wizard's banner names the package manager that is running -----------
# "sudo dnf install unmask-web-nginx" was what it said on every host: on
# Debian, Ubuntu and Alpine, and on an rpm host with yum alone.
next_cmd() { sed -n 's/^    sudo \(.*\) unmask-web-nginx .*/\1/p' "$T/out"; }
PRE_HOOK='stub_rec dnf' run_case systemd 0 "" 1
check "rpm with dnf: dnf install" "dnf install" "$(next_cmd)"
rm -rf "$T"
run_case sysvinit 0 "" 1
check "rpm without dnf: yum install" "yum install" "$(next_cmd)"
rm -rf "$T"
PRE_HOOK='stub_rec dnf' run_case systemd 0 "" configure
check "deb: apt install (whatever else is on the host)" "apt install" "$(next_cmd)"
rm -rf "$T"
run_case openrc 1 "" 0.1.48-r1
check "apk: apk add" "apk add" "$(next_cmd)"
rm -rf "$T"

# --- root follows no symbolic link the unmask user could have left -----------
# /etc/unmask and /var/lib/unmask are the unmask user's, so a link there is
# one that user may have made.  The script ran chown and chmod on them (both
# act on a link's target) and wrote the setup token through one: from a
# compromised daemon, the next install or upgrade reached root's files.
PRE_HOOK='printf "victim\n" > "$T/victim"; rm -f "$T/etc/unmask/config.yml"; ln -s "$T/victim" "$T/etc/unmask/config.yml"; ln -s "$T/token-victim" "$T/var/lib/unmask/.setup-token"; rm -f "$T/var/lib/unmask/nginx/http.inc"; ln -s "$T/victim" "$T/var/lib/unmask/nginx/http.inc"'
run_case systemd 0 "" 1
PRE_HOOK=
check "a linked config.yml is not chowned" 0 "$(called "^chown .*$T/etc/unmask/config.yml$")"
check "a linked config.yml is not chmodded" 0 "$(called "^chmod .*$T/etc/unmask/config.yml$")"
check "a linked config.yml is not written through" "victim" "$(cat "$T/victim")"
check "a linked config.yml is said" 1 "$(grep -c "config.yml is a symbolic link" "$T/out")"
check "the setup token is not written through a link" "absent" "$([ -e "$T/token-victim" ] && echo present || echo absent)"
check "the setup token replaces the link with a file" "file" "$([ -f "$T/var/lib/unmask/.setup-token" ] && [ ! -L "$T/var/lib/unmask/.setup-token" ] && echo file || echo other)"
check "the setup token is the token" 1 "$(grep -cE '^[0-9a-f]{36}$' "$T/var/lib/unmask/.setup-token")"
check "a linked http.inc is not chmodded" 0 "$(called "^chmod .*$T/var/lib/unmask/nginx/http.inc$")"
check "the render dir is chowned without following links" 1 "$(called "^chown -h -R unmask:unmask $T/var/lib/unmask/nginx$")"
rm -rf "$T"

# --- unmask-release on Alpine: its lines in /etc/apk/repositories ------------
# apk ran the package's script at the install alone, so the note it had written
# there -- with a command that does nothing on an install that is there already
# -- was never replaced.  An upgrade replaces the note, and adds nothing the
# operator has taken out.
T=$(mktemp -d)
repos() { # <args...>: run the script on $T/etc/apk/repositories
    sed "s|/etc/apk|$T/etc/apk|g" "$DIR/../release/scripts/postinstall-apk.sh" > "$T/release.sh"
    sh "$T/release.sh" "$@" > "$T/out" 2>&1
}
ours() { # what the file has of unmask's: "<lines> <notes> <old notes>"
    echo "$(grep -c '^https://unmask.sh/dl/apk/main$' "$T/etc/apk/repositories") $(grep -c 'to try one: apk upgrade .* unmask$' "$T/etc/apk/repositories") $(grep -cE 'to try one: apk (add|upgrade .*/main$)' "$T/etc/apk/repositories")"
}
mkdir -p "$T/etc/apk"
echo "https://dl-cdn.alpinelinux.org/alpine/v3.22/main" > "$T/etc/apk/repositories"
repos 0.1.64-r1
check "unmask-release, apk add: the repository and the note" "1 1 0" "$(ours)"
repos 0.1.64-r1
check "unmask-release, apk add once more: nothing twice" "1 1 0" "$(ours)"
# The two notes from before: a command that changes nothing on an install that
# is there already, and one that upgrades every package of the host.
for was in 's/one: apk upgrade /one: apk add /' 's|/main unmask$|/main|'; do
    sed "$was" "$T/etc/apk/repositories" > "$T/old" && cat "$T/old" > "$T/etc/apk/repositories"
    check "(the file with a note from before)" "1 0 1" "$(ours)"
    repos 0.1.65-r1 0.1.64-r1
    check "unmask-release, apk upgrade: the old note is replaced" "1 1 0" "$(ours)"
done
echo "https://dl-cdn.alpinelinux.org/alpine/v3.22/main" > "$T/etc/apk/repositories"
repos 0.1.65-r1 0.1.64-r1
check "unmask-release, apk upgrade: what the operator took out stays out" "0 0 0" "$(ours)"
check "unmask-release: the distribution's own line is kept" 1 "$(grep -c alpinelinux "$T/etc/apk/repositories")"
rm -rf "$T"

echo
if [ "$fails" -gt 0 ]; then
    echo "postinstall_test: $fails FAILED"
    exit 1
fi
echo "postinstall_test: all passed"
