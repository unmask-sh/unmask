# unmask: build the pure-Go static binary in a multi-stage image.
#
# Uses the same build flags as the distributed dist/unmask.
# If you want to reuse `make build-admin` output from CI, switching to a
# host-build → COPY pattern is faster (= skips the in-image go install).

FROM golang:1.27.4-alpine AS build
WORKDIR /src
RUN apk add --no-cache git
# admin/ is a standalone Go module.  Bundles embed assets like crawler-user-agents.json.
COPY admin/go.mod admin/go.sum ./admin/
# The module go.mod replaces the SQLite driver with (see admin/sqliteshim):
# `go mod download` reads its go.mod, so it comes with the two above.
COPY admin/sqliteshim/ ./admin/sqliteshim/
RUN cd admin && go mod download
COPY admin/ ./admin/
RUN cd admin && CGO_ENABLED=0 go build \
    -trimpath -ldflags="-s -w -X main.Version=docker-e2e" \
    -o /out/unmask ./cmd/unmask

# Runtime stage is alpine, not scratch (= shell required / for debugging).
# sqlite: the CLI scenario 49 checks and drops its ban row with (the daemon's
# database is SQLite unless docker-compose.mariadb.yml swaps it).
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata sqlite
COPY --from=build /out/unmask /usr/local/bin/unmask
RUN mkdir -p /var/lib/unmask /run/unmask /etc/unmask
COPY e2e/docker/unmask/config.yml /etc/unmask/config.yml
# Trust the e2e Web Bot Auth test CA (scenario 34): the daemon fetches the
# fake operator's JWK directory over TLS from the nginx container.  System
# trust store, exactly how a production operator would provision a private CA
# — the product itself never embeds one.
COPY e2e/docker/wba/ca.crt /usr/local/share/ca-certificates/unmask-e2e-wba-ca.crt
RUN update-ca-certificates

# A relay egress list for scenario 68 (a pass cookie bound to the relay's
# range).  Kept outside /var/lib/unmask -- a volume, so a file COPYed there
# would only reach a volume created empty -- and copied in by the compose
# command on every start.
COPY e2e/docker/unmask/relay-egress.json /usr/local/share/unmask-e2e/relay-egress.json

# unmask listens on 9477 (= reachable as http://unmask:9477/ from the nginx container in compose).
EXPOSE 9477
ENTRYPOINT ["/usr/local/bin/unmask"]
CMD ["serve", "-config", "/etc/unmask/config.yml"]
