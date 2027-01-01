# el9-ssh: OpenSSH on Red Hat Enterprise Linux 9.3 (CVE-2023-48795).
#
# The base is Red Hat's own UBI image, so os-release and the crypto policy are
# those of RHEL. Red Hat publishes the affected build 8.7p1-34.el9 to
# subscribers only.
#
# STAND-IN. The openssh packages are the rebuild of Rocky Linux 9.3 with the
# same version and release string, from the frozen 9.3 vault. The scanner
# compares that string and nothing else. A row for RHEL is correct for a RHEL
# build. That the rebuild has the same flaw is shown by the missing string
# kex-strict-s-v00@openssh.com in the program.
#
# One Dockerfile for many fixtures. The build arguments in fixtures.yaml say
# which packages and which state (states.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/el9-ssh/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.3@sha256:bc552efb4966aaa44b02532be3168ac1ff18e2af299d0fe89502a1d9fabafbc5

ARG ROCKY_RELEASE=9.3
ARG PACKAGES="openssh-server-8.7p1-34.el9"
# A client package that an update left behind. rpm refuses that state, so it is
# installed without its dependencies.
ARG LEFT_BEHIND=""

ADD --checksum=sha256:3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1 --chmod=0644 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/dnf-vault.sh,target=/run/lab/dnf-vault.sh \
    set -eu; sh /run/lab/dnf-vault.sh "$ROCKY_RELEASE" $PACKAGES \
        iproute-6.2.0-5.el9 procps-ng-3.3.17-13.el9 findutils-4.8.0-6.el9; \
    if [ -n "$LEFT_BEHIND" ]; then \
        if [ -s /run/lab/ca.crt ]; then export CURL_CA_BUNDLE=/run/lab/ca.crt; fi; \
        curl -sSfo /tmp/left.rpm "https://dl.rockylinux.org/vault/rocky/$ROCKY_RELEASE/BaseOS/x86_64/os/Packages/o/$LEFT_BEHIND.x86_64.rpm"; \
        rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9; \
        rpm -K /tmp/left.rpm; rpm -i --nodeps /tmp/left.rpm; rm /tmp/left.rpm; \
    fi

# The UBI image has no unit presets, so the package also enables sshd.socket. A
# normal installation enables the service only.
RUN --network=none useradd --create-home --shell /bin/sh labscan \
 && systemctl disable sshd.socket

COPY --chmod=0755 common/el-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=default
ARG LAB_START=unit
RUN --network=none --mount=type=bind,source=el9-ssh/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

ENV LAB_START=$LAB_START
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
