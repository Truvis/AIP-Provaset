# php-deb10-sury: PHP-FPM 5.6 of packages.sury.org on Debian 10
# (CVE-2019-11043). Counterexample of the break step.
#
# No row names the package php5.6-fpm. Debian fixed the flaw in its own 5.6.40
# (DLA-1970-1), so the branch is affected. The repository keeps only its last
# builds. The packages here are stand-ins: the name, version and source package
# that a build from before the fix would have, and no program.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-deb10-sury/Dockerfile lab/fixtures
FROM debian:buster-20190910-slim@sha256:80cc84d66e12d590d2f82ed7e57f906a89f8d10c5b9d7be23ed04e5c6dbb865b

ARG PHP_VERSION=5.6.40-12+0~20190902.16+debian10~1.gbp1

RUN --network=none set -e; \
    for p in common cli fpm; do \
        mkdir -p "/tmp/$p/DEBIAN"; \
        printf '%s\n' "Package: php5.6-$p" "Source: php5.6" "Version: $PHP_VERSION" "Architecture: amd64" \
            "Maintainer: lab <lab@invalid>" "Description: package entry for a test, without a program" > "/tmp/$p/DEBIAN/control"; \
        dpkg-deb -b "/tmp/$p" "/tmp/$p.deb"; \
    done; \
    dpkg -i /tmp/common.deb /tmp/cli.deb /tmp/fpm.deb; \
    rm -r /tmp/common* /tmp/cli* /tmp/fpm*

CMD ["sleep", "infinity"]
