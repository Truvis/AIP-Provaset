# nginx-org-el9: the package of nginx.org on Red Hat Enterprise Linux 9.6,
# next to nginx-filesystem of the distribution.
#
# nginx.org 1.28.3 is affected by CVE-2026-42945 and CVE-2026-9256. Its
# package is called nginx, like the source package of the distribution, and
# its epoch 2 makes 2:1.28.3 higher than every fixed version of RHEL 9.
# php-fpm of RHEL needs nginx-filesystem, so that package is often there
# without the nginx of the distribution. The build here is above both fixes
# of RHEL 9. A row on either name answers for the wrong build.
#
# nginx-filesystem comes from the archive of Rocky Linux 9.8. It holds
# directories and no program.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-org-el9/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.6@sha256:34880b64c07f28f64d95737f82f891516de9a3b43583f39970f7bf8e4cfa48b7

ADD --checksum=sha256:3a66e521e7a4abac9768d889c7cd60a8250f59512b275cf576c8a10ff34624c1 \
    https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9 /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
ADD --checksum=sha256:c4277cd2bc5d33f767824b4af2c7e2a9a0ea54420996bc35c0168da60d6bcea5 \
    https://nginx.org/packages/rhel/9/x86_64/RPMS/nginx-1.28.3-1.el9.ngx.x86_64.rpm /usr/local/lib/lab/nginx.rpm
ADD --checksum=sha256:11b002e732969b02dc17cd42dabdaf611ab424773d3b59a75fc3798fccb67956 \
    https://dl.rockylinux.org/vault/rocky/9.8/AppStream/x86_64/os/Packages/n/nginx-filesystem-1.20.1-28.el9_8.4.rocky.0.1.noarch.rpm /usr/local/lib/lab/nginx-filesystem.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9 \
        https://dl.rockylinux.org/vault/rocky/9.6/BaseOS/x86_64/os/ \
        https://dl.rockylinux.org/vault/rocky/9.6/AppStream/x86_64/os/ \
        -- iproute procps-ng findutils pcre2 shadow-utils systemd \
        /usr/local/lib/lab/nginx-filesystem.rpm /usr/local/lib/lab/nginx.rpm \
 && rm /usr/local/lib/lab/*.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    LAB_START="/usr/sbin/nginx -c /etc/nginx/nginx.conf" \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
