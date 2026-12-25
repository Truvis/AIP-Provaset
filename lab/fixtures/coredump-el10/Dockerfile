# coredump-el10: systemd 257.5 of the CentOS Hyperscale SIG on RHEL 10.1,
# affected by CVE-2025-4598.
#
# Red Hat's own fix for RHEL 10 is 257-23.el10. The SIG publishes systemd for
# EL10 as well. 257.5-1.4.hs+fb.el10 sorts above Red Hat's fix, was built on
# 19 May 2025, ten days before the flaw was published, and has no fix: systemd
# fixed the 257 branch in 257.6. Its core_pattern has no %d.
#
# The base is Red Hat's own image, so /etc/os-release says rhel 10.1. Its
# repository lists the newest builds only, so the libraries systemd needs come
# from Rocky Linux 10.1. openssl-libs stays that of the base image, because
# the rebuild would overwrite a file of another package.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/coredump-el10/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi10/ubi-minimal:10.1@sha256:5af8e51abe2a81b4247f05219284a627d37fb9ccf1055b90528a246fac11bc4d

ARG SYSTEMD_NVR=257.5-1.4.hs+fb.el10

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common,target=/run/lab/common \
    LAB_TRIM=1 LAB_EXCLUDE='openssl*' sh /run/lab/common/rpm-archive.sh \
        "Rocky-10 dl.rockylinux.org/vault/rocky/10.1/BaseOS/x86_64/os" \
        "HyperScale mirror.stream.centos.org/SIGs/10-stream/hyperscale/x86_64/packages-facebook" -- \
        "systemd-$SYSTEMD_NVR" "systemd-udev-$SYSTEMD_NVR"

COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

CMD ["sleep", "infinity"]
