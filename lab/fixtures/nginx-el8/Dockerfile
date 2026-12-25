# nginx-el8: nginx 1.24.0 from a module stream on Red Hat Enterprise Linux
# 8.10, affected by CVE-2026-42945 and CVE-2026-9256.
#
# The base image is Red Hat's UBI, so /etc/os-release says rhel 8.10. The rpm
# is the build of Rocky Linux 8 from the same source. Red Hat's build of the
# stream has another suffix behind "module". Every stream has its own fixed
# version, so the version alone says nothing without the stream.
#
# The rpm wants all nginx modules, with image libraries and more. They are
# left out (--nodeps): no program here needs them.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-el8/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/ubi-minimal:8.10@sha256:3adf3f3aa98223b24cb6ace8095c592d8dd1c6fccb3032727935c8528317df4d

ADD --checksum=sha256:ef1ca99bba38bb2869a06fbf46860fcdaeece796be98f8dfb0160b84bdbc69ab \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-8 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-8
ADD --checksum=sha256:df50865917a1737dd6d30dc4bbe95791321da94954de4f33f0dbef4ea539aadd \
    https://dl.rockylinux.org/pub/rocky/8/AppStream/x86_64/os/Packages/n/nginx-1.24.0-3.module+el8.10.0+40144+38158758.x86_64.rpm /usr/local/lib/lab/nginx.rpm
ADD --checksum=sha256:8ff24367dce54454d12e4d149b601dae5e496f6e86ddf82eec9a5fa73fe1dde6 \
    https://dl.rockylinux.org/pub/rocky/8/AppStream/x86_64/os/Packages/n/nginx-filesystem-1.24.0-3.module+el8.10.0+40144+38158758.noarch.rpm /usr/local/lib/lab/nginx-filesystem.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    LAB_RPM_OPTIONS=--nodeps \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-8 \
        https://dl.rockylinux.org/vault/rocky/8.9/BaseOS/x86_64/os/ \
        https://dl.rockylinux.org/vault/rocky/8.9/AppStream/x86_64/os/ \
        -- iproute procps-ng findutils pcre shadow-utils openssl-libs \
        /usr/local/lib/lab/nginx.rpm /usr/local/lib/lab/nginx-filesystem.rpm \
 && rm /usr/local/lib/lab/*.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    LAB_START=/usr/sbin/nginx \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
