# cups-fixed: cups-browsed on Debian 12 with the CVE-2024-47176 fix.
#
# cups-filters 1.28.17-3+deb12u1 is the bookworm security update
# (DSA-5778-1). The update also changes the packaged configuration to
# "BrowseRemoteProtocols dnssd". The upstream version is unchanged, so this
# is a backported fix.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/cups-fixed/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20241010T000000Z
ARG CUPS_FILTERS_VERSION=1.28.17-3+deb12u1

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "cups-browsed=$CUPS_FILTERS_VERSION" \
        cups-daemon iproute2 procps

COPY --chmod=0755 common/cups-entrypoint.sh /usr/local/sbin/lab-entrypoint

ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
