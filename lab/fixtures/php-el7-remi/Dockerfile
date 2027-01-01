# php-el7-remi: php-fpm 7.2.10-1.el7.remi on Red Hat Enterprise Linux 7
# (CVE-2019-11043). The remi repository ships PHP for RHEL under the package
# names of RHEL, so a row for RHEL compares 7.2.10 with 5.4.16.
#
# PHP 7.2 below 7.2.24 is affected. The repository keeps only its last
# builds, so the affected one cannot be installed. The packages here are
# stand-ins made in the first stage: the name, version and source package that
# a build of that repository would have, and no program. The version string
# follows the names of its later builds.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-el7-remi/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi7/ubi-minimal:7.6@sha256:9b89fd4aa15ef07c4728d15d7a25fb5f1d7a6e8226a23d59d850950e31d4f22d AS stand-in
ADD --checksum=sha256:8b48b04b336bd725b9e611c441c65456a4168083c4febc28e88828d8ec14827f \
    https://vault.centos.org/RPM-GPG-KEY-CentOS-7 /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7 \
        https://vault.centos.org/7.6.1810/os/x86_64/ \
        https://vault.centos.org/7.6.1810/updates/x86_64/ \
        -- rpm-build elfutils-libs
COPY php-el7-remi/php.spec /tmp/php.spec
RUN --network=none rpmbuild -bb /tmp/php.spec && mv /root/rpmbuild/RPMS/x86_64 /packages

FROM registry.access.redhat.com/ubi7/ubi-minimal:7.6@sha256:9b89fd4aa15ef07c4728d15d7a25fb5f1d7a6e8226a23d59d850950e31d4f22d

ADD --checksum=sha256:8b48b04b336bd725b9e611c441c65456a4168083c4febc28e88828d8ec14827f \
    https://vault.centos.org/RPM-GPG-KEY-CentOS-7 /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
ADD --checksum=sha256:89909e4504524736e19d2c09f000050afaa5938127cd173c60a7eaab13f8cb2b \
    https://nginx.org/packages/rhel/7/x86_64/RPMS/nginx-1.16.1-1.el7.ngx.x86_64.rpm /usr/local/lib/lab/nginx.rpm
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/el-repos.sh,target=/run/lab/el-repos.sh \
    --mount=type=bind,from=stand-in,source=/packages,target=/run/lab/packages \
    sh /run/lab/el-repos.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7 \
        https://vault.centos.org/7.6.1810/os/x86_64/ \
        https://vault.centos.org/7.6.1810/updates/x86_64/ \
        -- iproute procps-ng findutils elfutils-libs openssl pcre shadow-utils systemd \
        /usr/local/lib/lab/nginx.rpm \
        /run/lab/packages/php-common-7.2.10-1.el7.remi.x86_64.rpm \
        /run/lab/packages/php-fpm-7.2.10-1.el7.remi.x86_64.rpm \
 && rm /usr/local/lib/lab/nginx.rpm

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/php-state.sh,target=/run/lab/php-state.sh \
    LAB_FPM_LISTEN=127.0.0.1:9000 LAB_NGINX="/usr/sbin/nginx -c /etc/nginx/nginx.conf" \
    sh /run/lab/php-state.sh no-php /run/lab/rules/CVE-2019-11043/pattern-of-red-hat.conf
