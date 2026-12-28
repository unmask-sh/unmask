# Builder image for the OpenSSL 4 ABI plugin .so (= Ubuntu 26.10, Fedora 45,
# and other libcrypto.so.4 hosts).
#
# Fedora 45 ships OpenSSL 4.0 and has both amd64 + aarch64 base images, so the
# same Dockerfile builds an arm64 builder under `docker build --platform`.
# build-one.sh writes to dist/multi-modules-openssl4[-<arch>]/ keyed off the
# container's own uname -m, so one recipe serves both arches.
#
# What a module takes over from here is the library it names and the glibc
# symbols it asks for, which are no newer than 2.34: older than the glibc of
# any distribution with OpenSSL 4.
#
#   docker build --platform=linux/amd64 -t unmask-builder-openssl4 build-docker/openssl4/
#   docker run --rm --platform=linux/amd64 -v "$PWD:/work" unmask-builder-openssl4 <nginx-version>
#
# `make build-module-multi-openssl4` does both, for every version there is.
FROM fedora:45
RUN dnf install -y --setopt=tsflags=nodocs \
        gcc make tar gzip gawk diffutils findutils binutils perl-interpreter \
        openssl-devel pcre2-devel zlib-devel \
    && dnf clean all
WORKDIR /work
COPY build-one.sh /usr/local/bin/build-one.sh
RUN chmod 0755 /usr/local/bin/build-one.sh
ENTRYPOINT ["/usr/local/bin/build-one.sh"]
