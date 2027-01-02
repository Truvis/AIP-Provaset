# nginx-el9-module: nginx 1.24 from its module stream on Red Hat Enterprise
# Linux 9.8, with the fixes for CVE-2026-42945 and CVE-2026-9256.
# Counterexample of the break step: a fixed build that is reported as exposed.
#
# The builds of the module come from the archive of Rocky Linux 9.8. Their
# change log names both CVEs.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-el9-module/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.8@sha256:f26ef64172ea61f5ac5ba4be8c5c738bf8760b22b3e5148ce7b40f7308ab32db

ARG NGINX_NVR=1.24.0-7.module+el9.8.0+40319+5de55ea3.5.rocky.0.1

ADD --checksum=sha256:3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 \
        https://dl.rockylinux.org/vault/rocky/9.8/BaseOS/x86_64/os/ \
        https://dl.rockylinux.org/vault/rocky/9.8/AppStream/x86_64/os/ \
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
