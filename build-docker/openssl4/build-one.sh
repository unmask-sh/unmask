#!/bin/sh
# build-one.sh -- build one nginx version's OpenSSL-4-linked plugin .so inside
# the Fedora 45 builder container.
#
# Call: build-one.sh <nginx-version>     (ex: build-one.sh 1.30.9)
#
# Input (= the repo bind-mounted at /work):
#   /work/nginx-module/            the module source and its config
#   /work/tools/fetch-nginx-src.sh the pinned-sha256 download of the nginx source
#
# Output: /work/dist/multi-modules-openssl4[-<arch>]/<ver>/ngx_http_unmask_module.so
#   The arch suffix is taken from the CONTAINER's own uname -m, so the same
#   image (run natively or under `--platform=linux/arm64` qemu) lands amd64 in
#   multi-modules-openssl4/ and aarch64 in multi-modules-openssl4-arm64/ --
#   matching the Makefile's MULTI_OPENSSL4_DIR.  This keeps an aarch64 .so from
#   ever being written into the amd64 cache the placer trusts.
set -eu

NGX_VER="${1:-}"
if [ -z "$NGX_VER" ]; then
    echo "usage: build-one.sh <nginx-version>" >&2
    exit 1
fi

WORKDIR=/work
case "$(uname -m)" in
    x86_64)  ARCH_SUFFIX= ;;
    aarch64) ARCH_SUFFIX=-arm64 ;;
    *)       ARCH_SUFFIX=-$(uname -m) ;;
esac
OUT_DIR="$WORKDIR/dist/multi-modules-openssl4${ARCH_SUFFIX}/$NGX_VER"
mkdir -p "$OUT_DIR"

# The tarball is fetched, checked against the sha256 pinned in the repo and
# unpacked by the same script every other module build path uses.
SRC_DIR="/tmp/nginx-${NGX_VER}"
"$WORKDIR/tools/fetch-nginx-src.sh" "$NGX_VER" /tmp

cd "$SRC_DIR"
# --with-compat alone gives the dlopen ABI contract; the versions from before
# it are not built for OpenSSL 4 (OPENSSL4_NGINX_VERSIONS in the Makefile).
# The compiler and linker options are the ones every build path gives the
# module (nginx-module/hardening.sh).
CC_OPT="$(sh "$WORKDIR/nginx-module/hardening.sh" cc)"
LD_OPT="$(sh "$WORKDIR/nginx-module/hardening.sh" ld)"
./configure --with-compat --with-cc-opt="$CC_OPT" --with-ld-opt="$LD_OPT" --add-dynamic-module="$WORKDIR/nginx-module" >/dev/null
make modules

SO="$SRC_DIR/objs/ngx_http_unmask_module.so"
if [ ! -f "$SO" ]; then
    echo "build failed: $SO not found" >&2
    exit 2
fi
# Read the options back out of the .so: one that lost them does not reach
# the cache.
sh "$WORKDIR/tools/check-so-hardening.sh" "$SO"
# And the library it names, which is what this builder is for: beside an nginx
# on another OpenSSL it would load, and take every worker down at its first
# HTTPS connection.
if ! readelf -dW "$SO" | grep -qF '[libcrypto.so.4]'; then
    echo "build failed: $SO does not name libcrypto.so.4:" >&2
    readelf -dW "$SO" | grep -F NEEDED >&2
    exit 2
fi

cp -v "$SO" "$OUT_DIR/ngx_http_unmask_module.so"
echo ">>> built: $OUT_DIR/ngx_http_unmask_module.so (nginx $NGX_VER, OpenSSL 4, $(uname -m))"
