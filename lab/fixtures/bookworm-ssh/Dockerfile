# bookworm-ssh: OpenSSH on Debian 12, affected by CVE-2023-48795.
#
# openssh 1:9.2p1-2+deb12u1 is the last bookworm build before the fix
# (1:9.2p1-2+deb12u2, which is the build of the fixture ssh-vuln). The client
# has the flaw as well, and openssh-server depends on it.
#
# One Dockerfile for several fixtures. The build arguments in fixtures.yaml
# say which packages and which state (states.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/bookworm-ssh/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20231201T000000Z
ARG OPENSSH_VERSION=1:9.2p1-2+deb12u1
ARG PACKAGES="openssh-server openssh-client openssh-sftp-server"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p=$OPENSSH_VERSION"; done; \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" $pinned iproute2 procps; \
    rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; \
    useradd --create-home --shell /bin/sh labscan

COPY --chmod=0755 common/deb-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=default
ARG LAB_START=run
RUN --network=none --mount=type=bind,source=bookworm-ssh/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

ENV LAB_START=$LAB_START
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
