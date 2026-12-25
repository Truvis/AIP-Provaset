# cups-vuln: cups-browsed on Debian 12, affected by CVE-2024-47176.
#
# cups-filters 1.28.17-3 is the bookworm build before the fix
# (1.28.17-3+deb12u1, DSA-5778-1). The packaged configuration has
# "BrowseRemoteProtocols dnssd cups", so cups-browsed binds UDP 631 on all
# addresses. The package postinst enables cups-browsed.service (a symlink
# under /etc/systemd/system), but no init system runs in this container.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/cups-vuln/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20240920T000000Z
ARG CUPS_FILTERS_VERSION=1.28.17-3

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "cups-browsed=$CUPS_FILTERS_VERSION" \
        cups-daemon iproute2 procps

COPY --chmod=0755 common/cups-entrypoint.sh /usr/local/sbin/lab-entrypoint

ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
