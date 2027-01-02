# php-bionic-sury: PHP 7.3.9 of packages.sury.org on Ubuntu 18.04
# (CVE-2019-11043). The release has PHP 7.2 of its own, and its rows speak of
# that one only.
#
# PHP 7.3 below 7.3.11 is affected. The repository keeps only its last
# builds, so the affected one cannot be installed. The packages here are
# stand-ins: the name, version and source package that a build of that
# repository would have, and no program. The version string follows the names
# of its later builds. There is no web server either.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-bionic-sury/Dockerfile lab/fixtures
FROM ubuntu:bionic-20180426@sha256:c8c275751219dadad8fa56b3ac41ca6cb22219ff117ca98fe82b42f24e1ba64e

ARG PHP_VERSION=7.3.9-1+ubuntu18.04.1+deb.sury.org+1

RUN --network=none set -e; \
    for p in common cli fpm; do \
        mkdir -p "/tmp/$p/DEBIAN"; \
        printf '%s\n' "Package: php7.3-$p" "Source: php7.3" "Version: $PHP_VERSION" "Architecture: amd64" \
            "Maintainer: lab <lab@invalid>" "Description: package entry for a test, without a program" > "/tmp/$p/DEBIAN/control"; \
        dpkg-deb -b "/tmp/$p" "/tmp/$p.deb"; \
    done; \
    dpkg -i /tmp/common.deb /tmp/cli.deb /tmp/fpm.deb; \
    rm -r /tmp/common* /tmp/cli* /tmp/fpm*

CMD ["sleep", "infinity"]
