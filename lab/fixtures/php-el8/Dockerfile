# php-el8: PHP-FPM 7.2.11 and nginx 1.14.1 of the module streams on Red Hat
# Enterprise Linux 8, both with their packaged configuration (CVE-2019-11043).
#
# This is the packaged default that meets the condition: php-fpm brings
# /etc/nginx/default.d/php.conf, and the default server of nginx includes it.
# The base image is Red Hat's UBI 8.10. The packages come from the archive of
# CentOS 8.0, which rebuilt the same source. Red Hat's builds have another
# suffix behind "module". Rows do not model module streams.
#
# nginx wants all of its modules, with image libraries and more. They are
# left out (--nodeps): no program here needs them.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-el8/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/ubi-minimal:8.10@sha256:3adf3f3aa98223b24cb6ace8095c592d8dd1c6fccb3032727935c8528317df4d

ADD --checksum=sha256:146059788b214d7ba0dd70c1cf21111e594c6cfde201da8a9a88fe7101be8a78 \
    https://www.centos.org/keys/RPM-GPG-KEY-CentOS-Official /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-Official
ADD --checksum=sha256:3b59c2516239783ea2b98bcef20854cbbf0963f65167b651b01c89840dbd98b6 \
    https://vault.centos.org/8.0.1905/AppStream/x86_64/os/Packages/nginx-1.14.1-9.module_el8.0.0+184+e34fea82.x86_64.rpm /usr/local/lib/lab/nginx.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    LAB_RPM_OPTIONS=--nodeps \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-Official \
        https://vault.centos.org/8.0.1905/BaseOS/x86_64/os/ \
        https://vault.centos.org/8.0.1905/AppStream/x86_64/os/ \
        -- iproute procps-ng findutils pcre shadow-utils \
        php-fpm-7.2.11-1.module_el8.0.0+56+d1ca79aa php-common-7.2.11-1.module_el8.0.0+56+d1ca79aa \
        nginx-filesystem-1.14.1-9.module_el8.0.0+184+e34fea82 \
        /usr/local/lib/lab/nginx.rpm \
 && rm /usr/local/lib/lab/nginx.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

RUN --network=none \
    --mount=type=bind,source=common/php-state.sh,target=/run/lab/php-state.sh \
    LAB_FPM="/usr/sbin/php-fpm --daemonize" LAB_FPM_RUN=/run/php-fpm LAB_FPM_DIR=/etc LAB_NGINX=/usr/sbin/nginx \
    sh /run/lab/php-state.sh default
