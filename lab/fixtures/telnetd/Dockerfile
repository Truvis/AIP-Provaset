# telnetd: GNU InetUtils telnetd on Debian 12 (CVE-2026-24061).
#
# inetutils 2:2.4-2+deb12u1 is the last bookworm build before the fix
# (2:2.4-2+deb12u2, DSA-6106-1). The package adds a switched-off line to
# /etc/inetd.conf and starts nothing by itself. What differs between the
# fixtures is who starts telnetd: inetd, xinetd, a systemd socket or nobody.
#
# One Dockerfile for many fixtures. The build arguments in fixtures.yaml say
# which packages and which state (states.sh). Nothing opens a session: the
# state is proven by the listening port and the configuration.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/telnetd/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20260115T000000Z
ARG PACKAGES="inetutils-telnetd=2:2.4-2+deb12u1 inetutils-inetd=2:2.4-2+deb12u1"
# A second round from a later day, for a machine that was updated in part. The
# held packages keep their version and the status "hold ok installed".
ARG HOLD=""
ARG LATER_SNAPSHOT=""
ARG LATER_PACKAGES=""

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    set -eu; sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" $PACKAGES iproute2 procps; \
    if [ -n "$HOLD" ]; then apt-mark hold $HOLD; fi; \
    if [ -n "$LATER_SNAPSHOT" ]; then sh /run/lab/apt-snapshot.sh bookworm "$LATER_SNAPSHOT" $LATER_PACKAGES; fi; \
    useradd --create-home --shell /bin/sh labscan

COPY --chmod=0755 common/telnetd-entrypoint.sh /usr/local/sbin/lab-entrypoint

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=packaged
ARG LAB_START=inetd
RUN --network=none --mount=type=bind,source=telnetd/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

ENV LAB_START=$LAB_START
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
