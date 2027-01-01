# nginx-el9: the distribution's own nginx 1.20.1 on Red Hat Enterprise Linux
# 9.6, affected by CVE-2026-42945 and CVE-2026-9256.
#
# The base image is Red Hat's UBI, so /etc/os-release says rhel 9.6. Its
# repository keeps only the newest build. 2:1.20.1-22.el9_6.3 is the last one
# before the fixes for 9.6 (22.el9_6.6 and 22.el9_6.7) in the archive of Rocky
# Linux 9.6, which builds the same source under the same version. The server
# binary is in nginx-core, nginx has the unit.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-el9/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.6@sha256:34880b64c07f28f64d95737f82f891516de9a3b43583f39970f7bf8e4cfa48b7

ARG NGINX_NVR=1.20.1-22.el9_6.3

ADD --checksum=sha256:3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 \
        https://dl.rockylinux.org/vault/rocky/9.6/BaseOS/x86_64/os/ \
        https://dl.rockylinux.org/vault/rocky/9.6/AppStream/x86_64/os/ \
        -- "nginx-$NGINX_NVR" "nginx-core-$NGINX_NVR" "nginx-filesystem-$NGINX_NVR" \
        iproute procps-ng findutils

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    LAB_START=/usr/sbin/nginx \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
