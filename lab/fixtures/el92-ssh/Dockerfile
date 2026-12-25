# el92-ssh: Red Hat Enterprise Linux 9.2 with the openssh of 9.3 (CVE-2023-48795).
#
# Found by the breaker. "dnf update openssh-server" on a 9.2 machine without
# extended support installs the newest build of RHEL 9 and leaves
# redhat-release alone, so os-release still says 9.2. The build 8.7p1-34.el9 is
# affected (fixed in 8.7p1-34.el9_3.3) and sorts above the fix of the 9.2
# stream, 8.7p1-30.el9_2.3.
#
# STAND-IN. The openssh packages are the rebuild of Rocky Linux 9.3 with the
# same version and release string, as in el9-ssh. The base is Red Hat's own.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/el92-ssh/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.2@sha256:c8c7a06ce1c5fa23c1cbd7a0fd891eacd099bc232aa9985ddb183cfe98d1deaf

ARG PACKAGES="openssh-8.7p1-34.el9 openssh-server-8.7p1-34.el9"

ADD --checksum=sha256:3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1 --chmod=0644 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/dnf-vault.sh,target=/run/lab/dnf-vault.sh \
    sh /run/lab/dnf-vault.sh 9.3 $PACKAGES iproute-6.2.0-5.el9 procps-ng-3.3.17-13.el9 findutils-4.8.0-6.el9

RUN --network=none useradd --create-home --shell /bin/sh labscan \
 && systemctl disable sshd.socket

COPY --chmod=0755 common/el-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd
ENV LAB_START=unit
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
