# coredump-el91: systemd 250 on RHEL 9.1, affected by CVE-2025-4598.
#
# In RHEL 9.0 and 9.1 the helper systemd-coredump is in the package systemd.
# It moved to systemd-udev in 9.2, which is not installed here. A row that
# names only systemd-udev would miss this machine.
#
# The base is Red Hat's own image, so /etc/os-release says rhel 9.1. The
# package is the Rocky Linux 9.1 rebuild with the same version and release.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/coredump-el91/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.1.0@sha256:95413c8dacaac773421428947a431c1cb099d19b4b1125df77d5d1cd2f463ab8

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common,target=/run/lab/common \
    LAB_TRIM=1 sh /run/lab/common/rpm-archive.sh \
        "Rocky-9 dl.rockylinux.org/vault/rocky/9.1/BaseOS/x86_64/os" -- systemd-250-12.el9_1.3

COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

CMD ["sleep", "infinity"]
