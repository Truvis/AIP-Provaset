# squid-el8: Squid 4.15 from a module stream on Red Hat Enterprise Linux 8.10,
# affected by CVE-2025-62168.
#
# The base image is Red Hat's UBI, so /etc/os-release says rhel 8.10. The rpm
# is the build of Rocky Linux 8 from the same source. Red Hat's build has
# another suffix behind "module". Rows do not model module streams.
#
# The helper scripts of the package want a dozen Perl modules. They are left
# out (--nodeps): the proxy does not need them.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-el8/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/ubi-minimal:8.10@sha256:3adf3f3aa98223b24cb6ace8095c592d8dd1c6fccb3032727935c8528317df4d

ADD --checksum=sha256:ef1ca99bba38bb2869a06fbf46860fcdaeece796be98f8dfb0160b84bdbc69ab \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-8 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-8
ADD --checksum=sha256:f18fa339d50e1e2242550644806b9ca9a3d211d198de0b8a75a05f64954bd380 \
    https://dl.rockylinux.org/pub/rocky/8/AppStream/x86_64/os/Packages/s/squid-4.15-10.module+el8.10.0+2080+49064dbd.9.x86_64.rpm /usr/local/lib/lab/squid.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    LAB_RPM_OPTIONS=--nodeps \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-8 \
        https://dl.rockylinux.org/vault/rocky/8.9/BaseOS/x86_64/os/ \
        https://dl.rockylinux.org/vault/rocky/8.9/AppStream/x86_64/os/ \
        -- iproute procps-ng findutils shadow-utils systemd libecap libtdb libtool-ltdl openldap httpd-filesystem \
        /usr/local/lib/lab/squid.rpm \
 && rm /usr/local/lib/lab/squid.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=packaged
RUN --network=none \
    --mount=type=bind,source=common/squid-state.sh,target=/run/lab/squid-state.sh \
    sh /run/lab/squid-state.sh "$LAB_PLACE"
