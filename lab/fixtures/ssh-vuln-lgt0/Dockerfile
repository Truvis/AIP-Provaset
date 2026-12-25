# ssh-vuln-lgt0: the ssh-vuln fixture plus the documented workaround.
#
# Same package as ssh-vuln (openssh 1:9.2p1-2+deb12u2, affected by
# CVE-2024-6387). The only difference is one drop-in file that sets
# LoginGraceTime to 0, which removes the race the vulnerability needs.
# The setting lives in sshd_config.d on purpose: a collector that reads only
# /etc/ssh/sshd_config and ignores Include misses it.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/ssh-vuln-lgt0/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240620T000000Z
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u2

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
COPY --chmod=0644 ssh-vuln-lgt0/00-lab-logingracetime.conf /etc/ssh/sshd_config.d/00-lab-logingracetime.conf

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
