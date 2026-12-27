#!/bin/sh
# tools/pkgdeps-test.sh — prove the exact-version pin between unmask and its
# companion packages actually resolves, in every format.
#
# The .so and the daemon share the _bv / JA4 contract, so the companion
# packages pin unmask to the exact build, its RELEASE included.  That pin is
# spelled differently per packager:
#
#   rpm   unmask = 0.1.21-1        without the release, rpm matches any
#   deb   unmask (= 0.1.21-1)      dpkg compares the whole string
#   apk   unmask=0.1.21-r1         apk compares the whole version
#
# Getting it wrong makes the packages uninstallable together, which no unit
# test sees and which the build itself reports as success.  It happened the
# moment the release became settable: deb and apk were still pinning
# `0.1.21`, so `apt install` answered "held broken packages" and apk
# "breaks: unmask-plugin-nginx-0.1.21-r1[unmask=0.1.21]" -- against packages
# that had just built cleanly.
#
# rpm failed the other way round.  `unmask = 0.1.21` installs, and any later
# release satisfies it as well, so updating the core from one pre-release to
# the next left the module on the old one, and nothing said so.
#
# So this installs them, in a container, per format, checks both landed, and
# then offers the core's next release alone: it must not land beside the
# companion of the release before.
# Requires nfpm and docker; SKIPs loudly without them.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
V="${UNMASK_TEST_VERSION:-0.1.21}"
R="${UNMASK_TEST_RELEASE:-1}"
NFPM="${NFPM:-nfpm}"
fail=0

say() { printf '%s\n' "$*"; }

for t in "$NFPM" docker; do
    command -v "$t" >/dev/null 2>&1 || { say "SKIP: $t not on PATH"; exit 0; }
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# The pins as the templates spell them, expanded the same way the Makefile does.
DEP_RPM="unmask = $V-$R"
DEP_DEB="unmask (= $V-$R)"
DEP_APK="unmask=$V-r$R"

cat >"$WORK/core.yaml" <<EOF
name: unmask
arch: amd64
platform: linux
version: "$V"
release: "$R"
maintainer: unmask maintainers
description: core (probe)
EOF
# The core's next release, which comes without a companion of its own.
mkdir "$WORK/next"
sed "s/^release: .*/release: \"$((R + 1))\"/" "$WORK/core.yaml" >"$WORK/next/core.yaml"
cat >"$WORK/comp.yaml" <<EOF
name: unmask-plugin-nginx
arch: amd64
platform: linux
version: "$V"
release: "$R"
maintainer: unmask maintainers
description: companion (probe)
overrides:
  rpm:
    depends: ["$DEP_RPM"]
  deb:
    depends: ["$DEP_DEB"]
  apk:
    depends: ["$DEP_APK"]
EOF

for fmt in rpm deb apk; do
    "$NFPM" pkg -f "$WORK/core.yaml" -p "$fmt" -t "$WORK/" >/dev/null 2>&1
    "$NFPM" pkg -f "$WORK/comp.yaml" -p "$fmt" -t "$WORK/" >/dev/null 2>&1
    "$NFPM" pkg -f "$WORK/next/core.yaml" -p "$fmt" -t "$WORK/next/" >/dev/null 2>&1
done

say "== companion packages must install alongside the core they pin =="

# <count cmd> prints how many of the two are installed, <next cmd> updates the
# core alone, and <mixed cmd> succeeds when the new core stands beside the old
# companion.
check() { # <fmt> <image> <install cmd> <count cmd> <pin> <next cmd> <mixed cmd>
    _fmt=$1; _img=$2; _inst=$3; _count=$4; _pin=$5; _next=$6; _mixed=$7
    out=$(docker run --rm -v "$WORK:/w:ro" "$_img" sh -c \
        "cd /tmp && cp /w/*.$_fmt . 2>/dev/null; $_inst >/dev/null 2>&1; $_count
         cp /w/next/*.$_fmt . 2>/dev/null; $_next >/dev/null 2>&1; { $_mixed; } >/dev/null 2>&1 && echo mixed || echo together" 2>/dev/null || echo "0 error")
    # shellcheck disable=SC2086 # two words
    set -- $out
    if [ "${1:-0}" = "2" ]; then
        say "  ok    $_fmt    both installed with pin: $_pin"
    else
        say "  FAIL  $_fmt    pin '$_pin' does not resolve against the built package"
        say "        installed ${1:-0} of 2.  The companion pins a version string the core"
        say "        does not carry."
        fail=$((fail + 1))
    fi
    if [ "${2:-error}" = "together" ]; then
        say "  ok    $_fmt    the core's next release does not land beside the old companion"
    else
        say "  FAIL  $_fmt    the core moved to $V-$((R + 1)) and left the companion at $V-$R (${2:-error})"
        fail=$((fail + 1))
    fi
}

check rpm rockylinux:9 \
    "rpm -Uvh --nodigest --nosignature ./unmask-$V-$R.x86_64.rpm ./unmask-plugin-nginx-$V-$R.x86_64.rpm" \
    "rpm -qa | grep -c '^unmask'" "$DEP_RPM" \
    "rpm -U --nodigest --nosignature ./unmask-$V-$((R + 1)).x86_64.rpm" \
    "rpm -q unmask-$V-$((R + 1)) && rpm -q unmask-plugin-nginx-$V-$R"
check deb debian:12-slim \
    "apt-get install -qq ./unmask_$V-${R}_amd64.deb ./unmask-plugin-nginx_$V-${R}_amd64.deb" \
    "dpkg -l unmask unmask-plugin-nginx 2>/dev/null | grep -c '^ii'" "$DEP_DEB" \
    "apt-get install -qq --no-remove ./unmask_$V-$((R + 1))_amd64.deb" \
    "dpkg -l unmask | grep -q '^ii .* $V-$((R + 1)) ' && dpkg -l unmask-plugin-nginx | grep -q '^ii'"
check apk alpine:3.20 \
    "apk add --allow-untrusted ./unmask_$V-r${R}_x86_64.apk ./unmask-plugin-nginx_$V-r${R}_x86_64.apk" \
    "apk info 2>/dev/null | grep -c '^unmask'" "$DEP_APK" \
    "apk add --allow-untrusted ./unmask_$V-r$((R + 1))_x86_64.apk" \
    "apk info -v | grep -q '^unmask-$V-r$((R + 1))\$' && apk info -v | grep -q '^unmask-plugin-nginx-$V-r$R\$'"

say ""
if [ "$fail" -gt 0 ]; then
    say "FAILED: $fail format(s).  These packages build cleanly and cannot be installed."
    exit 1
fi
say "all formats resolve"
