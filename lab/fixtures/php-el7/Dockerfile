# php-el7: PHP-FPM on Red Hat Enterprise Linux 7.6 behind the nginx of
# nginx.org (CVE-2019-11043).
#
#   php-fpm 5.4.16-46.el7               the distribution's own, below the fix
#   rh-php72-php-fpm 7.2.10-3.el7       Software Collection, below the fix
#
# The base image is Red Hat's UBI, so /etc/os-release says rhel 7.6. The PHP
# packages come from the archive of CentOS 7, which rebuilt the same source
# under the same version. RHEL 7 has no nginx of its own.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-el7/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi7/ubi-minimal:7.6@sha256:9b89fd4aa15ef07c4728d15d7a25fb5f1d7a6e8226a23d59d850950e31d4f22d

ARG PHP_PACKAGES="php-fpm-5.4.16-46.el7 php-common-5.4.16-46.el7"
ARG FPM="/usr/sbin/php-fpm --daemonize"
ARG FPM_DIR=/etc
ARG FPM_RUN=/run/php-fpm

ADD --checksum=sha256:8b48b04b336bd725b9e611c441c65456a4168083c4febc28e88828d8ec14827f \
    https://vault.centos.org/RPM-GPG-KEY-CentOS-7 /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
ADD --checksum=sha256:1402b1ea263cd0e51e7fe77c89ab98d64dd08fdc54e7a4afe27b2782ddfc351c \
    https://www.centos.org/keys/RPM-GPG-KEY-CentOS-SIG-SCLo /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-SIG-SCLo
ADD --checksum=sha256:89909e4504524736e19d2c09f000050afaa5938127cd173c60a7eaab13f8cb2b \
    https://nginx.org/packages/rhel/7/x86_64/RPMS/nginx-1.16.1-1.el7.ngx.x86_64.rpm /usr/local/lib/lab/nginx.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    sh /run/lab/el-repos.sh "/etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7 /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-SIG-SCLo" \
        https://vault.centos.org/7.6.1810/os/x86_64/ \
        https://vault.centos.org/7.6.1810/updates/x86_64/ \
        https://vault.centos.org/7.6.1810/sclo/x86_64/rh/ \
        -- iproute procps-ng findutils elfutils-libs openssl pcre shadow-utils systemd $PHP_PACKAGES \
        /usr/local/lib/lab/nginx.rpm \
 && rm /usr/local/lib/lab/nginx.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/php-state.sh,target=/run/lab/php-state.sh \
    LAB_FPM="$FPM" LAB_FPM_RUN="$FPM_RUN" LAB_POOL_DIR="$FPM_DIR/php-fpm.d" LAB_FPM_LISTEN=127.0.0.1:9000 \
    LAB_NGINX="/usr/sbin/nginx -c /etc/nginx/nginx.conf" \
    sh /run/lab/php-state.sh rules /run/lab/rules/CVE-2019-11043/pattern-of-red-hat.conf
