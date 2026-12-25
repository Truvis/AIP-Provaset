# coredump-el97: systemd 252 on RHEL 9.7, fixed for CVE-2025-4598.
#
# 252-55.el9_7.7 is the fix (RHSA-2025:22660). The base is Red Hat's own
# image, so /etc/os-release says rhel 9.7. Its repository lists the newest
# build only, so the package is the Rocky Linux 9.7 rebuild, which adds
# ".rocky.0.1" to the release.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/coredump-el97/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.7@sha256:907b68736aa798b2d38255b7aa070b2a70acb90803864a40f05d0ec47556ddd0

ARG SYSTEMD_NVR=252-55.el9_7.7.rocky.0.1

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common,target=/run/lab/common \
    LAB_TRIM=1 sh /run/lab/common/rpm-archive.sh \
        "Rocky-9 dl.rockylinux.org/vault/rocky/9.7/BaseOS/x86_64/os" -- \
        "systemd-$SYSTEMD_NVR" "systemd-udev-$SYSTEMD_NVR"

COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

CMD ["sleep", "infinity"]
