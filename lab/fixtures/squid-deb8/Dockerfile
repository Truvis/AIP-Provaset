# squid-deb8: Debian 8, whose Squid is in a package named squid3
# (CVE-2025-62168). Counterexample of the break step.
#
# No row names that package. The project lists Squid 3.x up to 3.5.28 as
# affected. The packages here are stand-ins: the name, version and source
# package of the last build for Debian 8, and no program. The apt of this
# release cannot fetch over https, which a TLS-inspecting proxy needs.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-deb8/Dockerfile lab/fixtures
FROM debian:jessie-20210326-slim@sha256:b9b0e7354098cbd534861d7532c082fb81cdb4d893303ba1f322f52c9e583cd2

ARG SQUID_VERSION=3.4.8-6+deb8u9

RUN --network=none set -e; umask 022; \
    for p in squid3-common squid3; do \
        mkdir -p "/tmp/$p/DEBIAN"; \
        printf '%s\n' "Package: $p" "Version: $SQUID_VERSION" "Architecture: amd64" \
            "Maintainer: lab <lab@invalid>" "Description: package entry for a test, without a program" > "/tmp/$p/DEBIAN/control"; \
        [ "$p" = squid3 ] || sed -i '1a Source: squid3' "/tmp/$p/DEBIAN/control"; \
        dpkg-deb -b "/tmp/$p" "/tmp/$p.deb"; \
        dpkg -i "/tmp/$p.deb"; \
    done; \
    rm -r /tmp/squid3*

CMD ["sleep", "infinity"]
