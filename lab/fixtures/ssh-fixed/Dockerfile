# ssh-fixed: OpenSSH server on Debian 12 with the CVE-2024-6387 fix.
#
# openssh 1:9.2p1-2+deb12u3 is the bookworm security update (DSA-5724-1).
# The upstream version is still 9.2p1, which lies inside the upstream affected
# range (8.5p1 up to 9.7p1). This is the backported state: a check that looks
# at the upstream version or the banner alone calls it vulnerable.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/ssh-fixed/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240705T000000Z
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u3

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "openssh-server=$OPENSSH_VERSION" \
        "openssh-client=$OPENSSH_VERSION" \
        "openssh-sftp-server=$OPENSSH_VERSION" \
        iproute2 procps \
 && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
 && useradd --create-home --shell /bin/sh labscan

COPY --chmod=0755 common/ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
