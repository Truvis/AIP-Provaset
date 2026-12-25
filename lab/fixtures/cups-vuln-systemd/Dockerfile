# cups-vuln-systemd: the cups-vuln state with systemd as PID 1.
#
# Same package and configuration as cups-vuln (cups-filters 1.28.17-3,
# "BrowseRemoteProtocols dnssd cups"). systemd, D-Bus and Avahi are installed
# and systemd runs as init, so "systemctl is-enabled" and "systemctl
# is-active" answer for cups-browsed.service. This is the only fixture where
# the unit's active state can be observed.
#
# It needs a privileged container:
#   docker run -d --privileged --tmpfs /run --tmpfs /run/lock <image>
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/cups-vuln-systemd/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20240920T000000Z
ARG CUPS_FILTERS_VERSION=1.28.17-3

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "cups-browsed=$CUPS_FILTERS_VERSION" \
        cups-daemon systemd systemd-sysv dbus avahi-daemon iproute2 procps

ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
