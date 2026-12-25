# el8-ssh: OpenSSH on Red Hat Enterprise Linux 8.8 (CVE-2023-48795).
#
# The base is Red Hat's own UBI image, so os-release and the crypto policy are
# those of RHEL. Red Hat publishes the affected build 8.0p1-19.el8_8 to
# subscribers only.
#
# STAND-IN. The openssh packages are the rebuild of Rocky Linux 8.8 with the
# same version and release string, from the frozen 8.8 vault. See el9-ssh.
#
# On RHEL 8 the unit hands the lists of the crypto policy to sshd on the
# command line. "sshd -T" does not show that.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/el8-ssh/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/ubi-minimal:8.8@sha256:b93deceb59a58588d5b16429fc47f98920f84740a1f2ed6454e33275f0701b59

ARG ROCKY_RELEASE=8.8
ARG PACKAGES="openssh-server-8.0p1-19.el8_8"

ADD --checksum=sha256:ef1ca99bba38bb2869a06fbf46860fcdaeece796be98f8dfb0160b84bdbc69ab --chmod=0644 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-8 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-8

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/dnf-vault.sh,target=/run/lab/dnf-vault.sh \
    LAB_GPG_KEY=/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-8 sh /run/lab/dnf-vault.sh "$ROCKY_RELEASE" $PACKAGES \
        iproute-5.18.0-1.1.el8_8 procps-ng-3.3.15-13.el8 findutils-4.6.0-20.el8

# The UBI image has no unit presets, so the package also enables sshd.socket. A
# normal installation enables the service only.
RUN --network=none useradd --create-home --shell /bin/sh labscan \
 && systemctl disable sshd.socket

COPY --chmod=0755 common/el-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=default
ARG LAB_START=unit
RUN --network=none --mount=type=bind,source=el8-ssh/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

ENV LAB_START=$LAB_START
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
