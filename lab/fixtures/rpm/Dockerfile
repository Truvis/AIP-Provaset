# rpm: Rocky Linux 9.3 minimal with a handful of packages, for rpm collector
# coverage.
#
# The base image is pinned by digest and added packages come from the frozen
# 9.3 vault. The rpm database is sqlite (/var/lib/rpm/rpmdb.sqlite).
#
# openssh-server 8.7p1-34.el9_3.3 is installed and not started. Red Hat fixed
# CVE-2024-6387 for RHEL 9 in openssh 8.7p1-38.el9_4.1 (RHSA-2024:4312), so
# this build is affected. Things a collector meets here:
#   - no host keys exist, so "sshd -T" fails and sshd_config must be parsed;
#   - /etc/ssh/sshd_config is mode 0600 and includes sshd_config.d/*.conf,
#     which includes a crypto-policies file;
#   - "sshd -V" is not an option of this version: it prints "unknown option"
#     and then the version line;
#   - systemctl exists (systemd came in as a dependency) but systemd is not
#     running: "is-enabled" answers, "is-active" fails;
#   - the os-release ID is "rocky", not "rhel".
# nginx and cups-browsed are not installed. findutils is added because the
# minimal image has no find, which every installed RHEL system has.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/rpm/Dockerfile lab/fixtures
FROM rockylinux:9.3-minimal@sha256:305de618a5681ff75b1d608fd22b10f362867dff2f550a4f1d427d21cd7f42b4

ARG ROCKY_RELEASE=9.3
ARG OPENSSH_NVR=8.7p1-34.el9_3.3

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/dnf-vault.sh,target=/run/lab/dnf-vault.sh \
    sh /run/lab/dnf-vault.sh "$ROCKY_RELEASE" \
        "openssh-server-$OPENSSH_NVR" \
        iproute-6.2.0-5.el9 procps-ng-3.3.17-13.el9 findutils-4.8.0-6.el9

CMD ["sleep", "infinity"]
