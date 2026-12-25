# coredump-el9: systemd 252 on RHEL 9.6, affected by CVE-2025-4598.
#
#   252-51.el9_6.2 with systemd-udev      affected, the helper is there
#   252-51.el9_6.2 without systemd-udev   the helper is not there
#
# From RHEL 9.2 on the helper is in the package systemd-udev. The base is Red
# Hat's own image, so /etc/os-release says rhel 9.6. Its repository lists the
# newest build only, so the packages are the Rocky Linux rebuilds with the
# same version and release.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/coredump-el9/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.6@sha256:34880b64c07f28f64d95737f82f891516de9a3b43583f39970f7bf8e4cfa48b7

ARG SYSTEMD_NVR=252-51.el9_6.2
ARG PACKAGES="systemd systemd-udev"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common,target=/run/lab/common \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p-$SYSTEMD_NVR"; done; \
    LAB_TRIM=1 sh /run/lab/common/rpm-archive.sh \
        "Rocky-9 dl.rockylinux.org/vault/rocky/9.6/BaseOS/x86_64/os" -- $pinned

COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

CMD ["sleep", "infinity"]
