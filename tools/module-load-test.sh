#!/bin/sh
# Load a built ngx_http_unmask_module.so into the nginx of a distribution it
# is built for, start that nginx, and ask it something over HTTPS.
#
# The ABIs built in containers (build-docker/) were once only ever loaded on
# the maintainer's lab before a release; nothing in this tree or in CI ran
# them.  That matters most when the build changes: a linker option such as
# BIND_NOW turns a symbol the host cannot resolve into a refused load, which
# is the right failure -- and one that has to be seen here, not on a host.
# `nginx -t` with a load_module line sees that much: it dlopen()s the module,
# checks its signature against the binary, and parses a directive only the
# module provides.
#
# What it does not see is a module that names another libcrypto than nginx's:
# where both libraries are installed, that one loads, nginx -t passes, and
# every worker dies at its first HTTPS connection.  So two requests follow,
# answered with the JA4 fingerprint of the client asking, which the module
# takes from the handshake.
#
#   module-load-test.sh <abi> [dist dir]
#     abi       openssl4 | openssl11 | openssl10 | glibc212
#     dist dir  where the multi-modules-* caches are (default: dist)
#
# Needs docker, openssl (for a certificate) and the network (the container
# installs its distribution's nginx, or nginx.org's package where the
# distribution has none).
set -eu

ABI="${1:-}"
DIST="${2:-dist}"
case "$ABI" in
openssl4)
	# Fedora 45: OpenSSL 4.0, and the nginx the release came out with (no
	# `updates` repository), whose version stays what it is.
	IMAGE=fedora:45
	VER=1.30.5
	CACHE=multi-modules-openssl4
	INSTALL='dnf -y --disablerepo=updates install nginx-core >/tmp/dnf.log 2>&1 || { tail -n 5 /tmp/dnf.log; false; }'
	;;
openssl11)
	# AlmaLinux 8: OpenSSL 1.1.1, nginx 1.24 from its module stream.
	IMAGE=almalinux:8
	VER=1.24.0
	CACHE=multi-modules-openssl11
	INSTALL='dnf -q -y module enable nginx:1.24 >/dev/null && dnf -q -y install nginx >/dev/null'
	;;
openssl10)
	# CentOS 7: OpenSSL 1.0.2.  Its repositories are gone (EOL), so the
	# nginx.org package for it is fetched and unpacked directly.
	IMAGE=centos:7
	VER=1.20.1
	CACHE=multi-modules-openssl10
	INSTALL='curl -fsS -o /tmp/nginx.rpm http://nginx.org/packages/centos/7/x86_64/RPMS/nginx-1.20.1-1.el7.ngx.x86_64.rpm && rpm -U --nodeps /tmp/nginx.rpm >/dev/null 2>&1'
	;;
glibc212)
	# CentOS 6: glibc 2.12, OpenSSL 1.0.1.  Same as above (and plain http:
	# its OpenSSL cannot reach a current TLS endpoint).
	IMAGE=centos:6
	VER=1.18.0
	CACHE=multi-modules-glibc212
	INSTALL='curl -fsS -o /tmp/nginx.rpm http://nginx.org/packages/centos/6/x86_64/RPMS/nginx-1.18.0-2.el6.ngx.x86_64.rpm && rpm -U --nodeps /tmp/nginx.rpm >/dev/null 2>&1'
	;;
*)
	echo "usage: module-load-test.sh openssl4|openssl11|openssl10|glibc212 [dist dir]" >&2
	exit 2
	;;
esac

SO="$DIST/$CACHE/$VER/ngx_http_unmask_module.so"
[ -f "$SO" ] || { echo "module-load-test: $SO is not built (make build-module-multi-${ABI})" >&2; exit 2; }

# What the container is given: the module, a certificate for these two
# requests, a configuration, and what to do with them.
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp "$SO" "$T/ngx_http_unmask_module.so"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
	-keyout "$T/key.pem" -out "$T/cert.pem" >/dev/null 2>&1 \
	|| { echo "module-load-test: openssl made no certificate" >&2; exit 2; }
# The directive and the variable are ones only the module knows, so a
# configuration that parses proves the module was loaded and registered, not
# merely that the file opened.  The secret is a placeholder.
cat > "$T/nginx.conf" <<'CONF'
load_module /t/ngx_http_unmask_module.so;
error_log /tmp/error.log;
pid /tmp/nginx.pid;
events {}
http {
    unmask_bv_secret "module-load-test-placeholder-secret";
    access_log off;
    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /t/cert.pem;
        ssl_certificate_key /t/key.pem;
        location / { return 200 "$client_ja4"; }
    }
}
CONF
cat > "$T/ask.sh" <<'ASK'
set -e
eval "$INSTALL"
nginx -v 2>&1
nginx -t -c /t/nginx.conf
nginx -c /t/nginx.conf
for i in 1 2; do
	ja4=$(curl -ksS -m 10 https://127.0.0.1:8443/) || ja4=
	echo "over HTTPS: ${ja4:-no answer}"
	echo "$ja4" | grep -Eq '^t1[0-3]i[0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$' \
		|| { tail -n 5 /tmp/error.log; exit 1; }
done
ASK
chmod -R a+rX "$T"

# (nofile: the rpm of CentOS 6 and 7 closes every descriptor there can be
# before it runs a scriptlet, which takes minutes where docker sets no limit.)
docker run --rm --platform=linux/amd64 --ulimit nofile=1024 -e INSTALL="$INSTALL" -v "$T:/t:ro" "$IMAGE" sh /t/ask.sh \
	|| { echo "module-load-test: $ABI: nginx $VER on $IMAGE does not work with the module" >&2; exit 1; }
echo "module-load-test: $ABI: nginx $VER on $IMAGE works with $SO"
