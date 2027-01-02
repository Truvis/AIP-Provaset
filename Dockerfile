# provaset scanner image.
#
# Stage "build" compiles a static binary (CGO disabled) and lays out the
# final file tree. The final stage starts from an empty image and holds the
# binary, a CA bundle, two account files and empty mount points. It has no
# shell, no package manager, no detection content and no keys. Content is
# pulled at run time and verified against the public keys mounted at /trust.
#
#   docker build -t provaset:dev .
#   docker run --rm provaset:dev version
#
# Building behind a TLS-inspecting proxy: pass the proxy as a build argument
# and the CA bundle as a build secret. The bundle must hold every root the
# module download needs. It is read by the download step only and is never
# written to a layer.
#
#   docker build --build-arg HTTPS_PROXY=http://proxy.example:3128 \
#     --secret id=build_ca,src=/path/to/ca-bundle.crt -t provaset:dev .

ARG GO_IMAGE=golang:1.27-alpine

FROM ${GO_IMAGE} AS build

# GOTOOLCHAIN=local: fail if go.mod asks for a newer Go than this image has,
# instead of downloading a toolchain during the build.
ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOTOOLCHAIN=local

WORKDIR /src

# Module download is its own layer so that source edits do not repeat it.
# go.sum pins every module by hash.
COPY go.mod go.sum ./
RUN --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi; \
    go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY schema/ ./schema/
# The set-up script for Windows machines, which the console offers for download.
COPY scripts/windows/embed.go scripts/windows/Prepare-ProvasetTarget.ps1 ./scripts/windows/

RUN go build -trimpath -ldflags="-s -w" -o /out/provaset ./cmd/provaset \
    && /out/provaset version

# File tree of the final image. Account 65532 owns /data, /console and the two
# places for volumes of compose.yaml, /key and /published, and nothing else. A new
# volume of Docker takes owner and mode from the directory in the image, so
# scripts/tools/Dockerfile makes /console and /published in the same way. The
# console refuses a data directory that everybody can open.
RUN mkdir -p /rootfs/usr/local/bin /rootfs/etc/ssl/certs \
        /rootfs/config /rootfs/trust /rootfs/tmp \
        /rootfs/data/state /rootfs/data/reports \
        /rootfs/console/data /rootfs/console/state \
        /rootfs/key /rootfs/published/content /rootfs/published/trust /rootfs/published/status \
    && cp /out/provaset /rootfs/usr/local/bin/provaset \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && printf '%s\n' 'root:x:0:0:root:/:/sbin/nologin' 'provaset:x:65532:65532:provaset:/data:/sbin/nologin' > /rootfs/etc/passwd \
    && printf '%s\n' 'root:x:0:' 'provaset:x:65532:' > /rootfs/etc/group \
    && chmod 0755 /rootfs/usr/local/bin/provaset \
    && chmod 0644 /rootfs/etc/passwd /rootfs/etc/group /rootfs/etc/ssl/certs/ca-certificates.crt \
    && chmod 1777 /rootfs/tmp \
    && chown -R 65532:65532 /rootfs/data /rootfs/console /rootfs/key /rootfs/published \
    && chmod 0775 /rootfs/data \
    && chmod 0770 /rootfs/data/state /rootfs/data/reports \
    && chmod 0700 /rootfs/console /rootfs/console/data /rootfs/console/state /rootfs/key \
    && chmod 0755 /rootfs/published /rootfs/published/content /rootfs/published/trust /rootfs/published/status

FROM scratch

ARG VERSION=0.7.0
ARG REVISION=unknown
ARG CREATED=unknown

LABEL org.opencontainers.image.title="provaset" \
      org.opencontainers.image.description="Vulnerability scanner that evaluates signed, declarative detection content against read-only facts collected from Linux targets." \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.base.name="scratch"

# Ownership and modes set in the build stage are kept by a copy between stages.
COPY --from=build /rootfs/ /

# /config  configuration file (mount read-only)
# /trust   public keys the content signature is checked against (mount read-only)
# /data    state (/data/state) and reports (/data/reports)
# /console everything of the web console (compose.yaml, examples/console/docker-compose.yml)
# /key     the master key of a console from compose.yaml
# /published  signed content, trusted keys and the state of the version data, written by the
#          helper of compose.yaml (mount read-only)
VOLUME ["/data"]
WORKDIR /data

USER 65532:65532

# A soft limit for the Go heap: the scanner collects garbage harder near it
# instead of growing. The compose files set the hard limit for the container.
ENV GOMEMLIMIT=1GiB

# Healthy means: the state directory is readable and holds an active,
# verified content set. A one-shot command such as "scan" exits before the
# first check. If the configuration uses another state directory, or the
# container runs the web console ("console health --config <file>"), override
# this check in the compose file.
HEALTHCHECK --interval=5m --timeout=20s --start-period=2m --retries=3 \
    CMD ["/usr/local/bin/provaset", "content", "status", "--state", "/data/state"]

ENTRYPOINT ["/usr/local/bin/provaset"]
CMD ["run", "--config", "/config/provaset.yaml"]
