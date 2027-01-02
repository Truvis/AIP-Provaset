# squid-xenial: Ubuntu 16.04 with Squid 3.5.12-1ubuntu8.1, the build of Ubuntu
# 16.10 (CVE-2025-62168). Counterexample of the break step.
#
# Ubuntu 16.10 ended in 2017, so its build has no fix. It sorts above Ubuntu's
# fix for 16.04 (3.5.12-1ubuntu7.16+esm5). The packages here are stand-ins: the
# name, version and source package, and no program.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-xenial/Dockerfile lab/fixtures
FROM ubuntu:16.04@sha256:1f1a2d56de1d604801a9671f301190704c25d604a416f59e03c04f5c6ffee0d6

ARG SQUID_VERSION=3.5.12-1ubuntu8.1

RUN --network=none set -e; umask 022; \
    for p in squid-common squid; do \
        mkdir -p "/tmp/$p/DEBIAN"; \
        printf '%s\n' "Package: $p" "Source: squid3" "Version: $SQUID_VERSION" "Architecture: amd64" \
            "Maintainer: lab <lab@invalid>" "Description: package entry for a test, without a program" > "/tmp/$p/DEBIAN/control"; \
        dpkg-deb -b "/tmp/$p" "/tmp/$p.deb"; \
        dpkg -i "/tmp/$p.deb"; \
    done; \
    rm -r /tmp/squid*

CMD ["sleep", "infinity"]
