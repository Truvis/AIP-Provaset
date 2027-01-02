# nginx-rocky9: the distribution's own nginx on Rocky Linux 9.6. It is built
# from the same source as the affected build of RHEL 9.6 (nginx-el9), and no
# feed speaks about Rocky Linux.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-rocky9/Dockerfile lab/fixtures
FROM rockylinux/rockylinux:9.6-minimal@sha256:042f15105ed41c38b2fa601914ba8a1c1c77328a8cd22349246e52303e6f3731

ARG NGINX_NVR=1.20.1-22.el9_6.3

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
