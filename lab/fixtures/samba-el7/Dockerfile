# samba-el7: Samba on RHEL 7, for CVE-2020-1472.
#
# One row (fixed 0:4.10.16-9.el7_9) covers builds with both defaults of
# "server schannel":
#
#   4.7.1-6.el7        RHEL 7.5, built-in default auto
#   4.10.16-5.el7      RHEL 7.9, built-in default yes
#   4.10.16-9.el7_9    the fix (RHSA-2020:5439)
#
# The base is Red Hat's own image, so /etc/os-release says rhel 7.9. Its
# repository has no samba. The packages are the CentOS 7 rebuilds with the
# same version and release. Samba on this distribution has no Active
# Directory domain controller, so the domain controller is a classic one.
# systemd comes with it as a dependency: that makes the image the state
# r7-default of CVE-2025-4598 as well.
#
# The build arguments in fixtures.yaml choose the build and the state
# (common/samba-state.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-el7/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi7/ubi-minimal:7.9@sha256:244564fff3841542a17abe5d7daf5c803676dc13af48ea5302218b31ee1c2db7

# Directories of the CentOS vault. The updates of 7.9 are always among them,
# because the base image has some libraries from there. The build for 7.5 adds
# "7.5.1804/os".
ARG VAULT="7.9.2009/os 7.9.2009/updates"
ARG SAMBA_NVR=4.10.16-5.el7

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common,target=/run/lab/common \
    set -eu; repo() { echo "CentOS-7 vault.centos.org/$1/x86_64"; }; set --; \
    for v in $VAULT; do set -- "$@" "$(repo "$v")"; done; \
    LAB_TRIM=1 sh /run/lab/common/rpm-archive.sh "$@" -- \
        "samba-$SAMBA_NVR" "samba-common-tools-$SAMBA_NVR"

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=r79-dc-no
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
