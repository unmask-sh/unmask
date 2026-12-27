#!/bin/sh
# unmask-release postinstall (apk).
#
# Distribution uses a single path / single channel:
#   https://unmask.sh/dl/apk/main/{x86_64,aarch64}/APKINDEX.tar.gz
# apk-tools only reads `/etc/apk/repositories` (= a single file).  The zypper-style
# `/etc/apk/repositories.d/` does not apply.  Append the unmask line there.
#
# Note: do not use `set -e`.  This script has no abort requirement, and busybox
# ash's `if ! cmd` interaction can silently abort (= same pattern as 17:39 / 18:00
# [A]); printing a warning and continuing is the design that avoids blocking
# apk install.
#
# To prevent duplicate appends, branch on the result of `grep -Fxq` via a
# variable (= avoids `if !`).
#
# It runs after an upgrade as well, with the version before as $2.  A line
# that is not in the file by then is one the operator took out, and stays out:
# what an upgrade does is to replace the note this package used to write.

REPO_FILE=/etc/apk/repositories
upgrade=0
[ -n "${2:-}" ] && upgrade=1
LINE="https://unmask.sh/dl/apk/main"

mkdir -p "$(dirname "$REPO_FILE")" 2>/dev/null || true
[ -e "$REPO_FILE" ] || ( : > "$REPO_FILE" )

already=0
grep -Fxq "$LINE" "$REPO_FILE" 2>/dev/null && already=1
if [ "$already" = 0 ] && [ "$upgrade" = 0 ]; then
    echo "$LINE" >> "$REPO_FILE"
fi

# Pre-release channel.  Left OUT of this file on purpose: apk has no
# enabled=0, so a line here would be live, and an ordinary `apk upgrade` would
# start pulling pre-releases.  apk's equivalent of "only when asked" is a
# per-command flag, which needs no configuration at all and leaves no state to
# undo:
#
#   apk upgrade --repository https://unmask.sh/dl/testing/apk/main unmask
#
# upgrade, not add: `apk add` on a package that is already installed changes
# nothing, which is every reporter's situation -- the earlier wording of this
# note installed nothing at all for them.  With the package named, only unmask
# moves, and the companion packages with it, which their exact-version pins
# require; with none named, every package of the host does.
#
# The signing key is already installed by this package and is shared by both
# channels, so nothing further is needed.  The note goes in the file because
# that is where somebody looks when asked to try a build.
NOTE="# unmask pre-release builds are NOT enabled here -- to try one: apk upgrade --repository https://unmask.sh/dl/testing/apk/main unmask"
# The notes this package used to write.  Replace one rather than add beside
# it: the first command does nothing on an existing install, and the second
# upgrades the whole host.
replaced=0
for OLD_NOTE in \
    "# unmask pre-release builds are NOT enabled here -- to try one: apk add --repository https://unmask.sh/dl/testing/apk/main unmask" \
    "# unmask pre-release builds are NOT enabled here -- to try one: apk upgrade --repository https://unmask.sh/dl/testing/apk/main"
do
    grep -Fxq "$OLD_NOTE" "$REPO_FILE" 2>/dev/null || continue
    replaced=1
    grep -vFx "$OLD_NOTE" "$REPO_FILE" > "$REPO_FILE.unmask.$$" && cat "$REPO_FILE.unmask.$$" > "$REPO_FILE"
    rm -f "$REPO_FILE.unmask.$$"
done
noted=0
grep -Fxq "$NOTE" "$REPO_FILE" 2>/dev/null && noted=1
if [ "$noted" = 0 ] && { [ "$upgrade" = 0 ] || [ "$replaced" = 1 ]; }; then
    echo "$NOTE" >> "$REPO_FILE"
fi

exit 0
