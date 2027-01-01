# samba-focal-systemd: the Samba of Ubuntu 20.04 with systemd as PID 1.
#
# The environment of the service manager reaches a server only where the manager
# runs. In a container without systemd nothing reads /etc/systemd, and a state
# that rests on it is no state of that machine. samba-ad-dc.service is enabled,
# as on a domain controller. It ends at once, because no domain was made here:
# what counts is how it is started.
#
# It needs a privileged container:
#   docker run -d --privileged --tmpfs /run --tmpfs /run/lock <image>
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-focal-systemd/Dockerfile lab/fixtures
FROM ubuntu:focal-20200423@sha256:238e696992ba9913d24cfc3727034985abd136e08ee3067982401acdc30cbf3f

ARG SAMBA_VERSION=2:4.11.6+dfsg-0ubuntu1
ARG PACKAGES="samba samba-common samba-common-bin samba-libs python3-samba samba-dsdb-modules libwbclient0"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    set -eu; pinned=; \
    for p in $PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh "archive.ubuntu.com/ubuntu focal main" -- $pinned systemd systemd-sysv dbus

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=u20-manager-environment
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE" \
 && systemctl unmask samba-ad-dc.service && systemctl enable samba-ad-dc.service

ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
