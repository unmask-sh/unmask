#!/bin/sh
# Print a short hash of what a module .so is built from: the source
# (nginx-module/config and the non-test .c / .h files), the compiler and
# linker options (nginx-module/hardening.sh) and the container recipes
# (build-docker/*/build-one.sh).  The Makefile stamps every cached module .so
# with it (dist/multi-modules*/<nginx version>/.src-hash) and rebuilds a
# cached .so whose stamp differs; the release tooling refuses a cache that
# carries no stamp or another one.  One script, so the two sides never
# disagree on what is hashed.
#
#   module-src-hash.sh             the stamp of the OpenSSL 3, 1.1 and 1.0
#                                  and glibc 2.12 modules
#   module-src-hash.sh openssl4    of the OpenSSL 4 modules
#
# The options and the recipes are in it because a change to either changes
# the binary as surely as a change to the source: while the hash covered the
# source alone, a fix made in the options left every cached .so "current".
#
# The OpenSSL 4 recipe is hashed for the modules it makes and for no others.
# It came last: counted in with the rest, it would have had every module of
# the other ABIs built again for nothing -- and a host whose module is another
# file after an update is asked to restart nginx.
cd "$(dirname "$0")/.." || exit 1
case "${1:-}" in
"")       recipes=$(LC_ALL=C ls build-docker/*/build-one.sh | grep -v '^build-docker/openssl4/') ;;
openssl4) recipes=build-docker/openssl4/build-one.sh ;;
*)        echo "usage: module-src-hash.sh [openssl4]" >&2; exit 2 ;;
esac
LC_ALL=C cat nginx-module/config nginx-module/hardening.sh \
    $recipes \
    $(LC_ALL=C ls nginx-module/src/*.c nginx-module/src/*.h | grep -v -E '_fuzz\.c$|_test\.c$') | sha256sum | cut -c1-16
