# squid-el9: the distribution's own Squid 5.5 on Red Hat Enterprise Linux 9.6,
# affected by CVE-2025-62168.
#
# 7:5.5-19.el9_6.1 is the last build before the fix for 9.6 (19.el9_6.2). The
# base image is Red Hat's UBI, the rpm comes from the archive of Rocky Linux
# 9.6, which builds the same source under the same version. squid.conf is
# mode 0640 here, so an account without root cannot read it, and the unit
# takes the name of the file from /etc/sysconfig/squid.
#
# The helper scripts of the package want a dozen Perl modules. They are left
# out (--nodeps): the proxy does not need them.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-el9/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.6@sha256:34880b64c07f28f64d95737f82f891516de9a3b43583f39970f7bf8e4cfa48b7

ADD --checksum=sha256:3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
ADD --checksum=sha256:2b6d0e493f0f4809e6e3f87230591fdfba1f480f402e1d29c7c04a09144dae67 \
    https://dl.rockylinux.org/vault/rocky/9.6/AppStream/x86_64/os/Packages/s/squid-5.5-19.el9_6.1.x86_64.rpm /usr/local/lib/lab/squid.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    LAB_RPM_OPTIONS=--nodeps \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 \
        https://dl.rockylinux.org/vault/rocky/9.6/BaseOS/x86_64/os/ \
        https://dl.rockylinux.org/vault/rocky/9.6/AppStream/x86_64/os/ \
        -- iproute procps-ng findutils shadow-utils systemd libecap libtdb libtool-ltdl openldap httpd-filesystem \
        /usr/local/lib/lab/squid.rpm \
 && rm /usr/local/lib/lab/squid.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=packaged
RUN --network=none \
    --mount=type=bind,source=common/squid-state.sh,target=/run/lab/squid-state.sh \
    sh /run/lab/squid-state.sh "$LAB_PLACE"
