# squid-deb11-kept: Debian 11 with the Squid 3.5.23 of Debian 9
# (CVE-2025-62168). Counterexample of the break step.
#
# A package on hold stays when the release is upgraded. The Squid of Debian 9
# was built from a source package named squid3. The rows for later releases
# name the source squid.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-deb11-kept/Dockerfile lab/fixtures
FROM debian:bullseye-20211011-slim@sha256:dddc0f5f01db7ca3599fd8cf9821ffc4d09ec9d7d15e49019e73228ac1eee7f9

ARG SNAPSHOT=20220601T000000Z
ARG SQUID_VERSION=3.5.23-5+deb9u7

# First what Debian 11 still has of what Squid needs, then the kept packages
# from the archive of Debian 9, which calls its security suite stretch/updates.
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bullseye "$SNAPSHOT" \
        iproute2 procps logrotate squid-langpack libdbi-perl lsb-base netbase adduser libecap3 libltdl7 libcap2 \
        libdb5.3 libexpat1 libxml2 libldap-2.4-2 libsasl2-2 libnetfilter-conntrack3 libgssapi-krb5-2 libkrb5-3 \
 && sed 's|\$suite-security|$suite/updates|' /run/lab/apt-snapshot.sh > /tmp/apt.sh \
 && sh /tmp/apt.sh stretch "$SNAPSHOT" "squid=$SQUID_VERSION" "squid-common=$SQUID_VERSION" \
 && rm /tmp/apt.sh \
 && apt-mark hold squid squid-common

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

RUN --network=none mkdir -p /usr/local/lib/lab \
 && echo 'cache_peer parent.invalid parent 3128 0 login=lab:lab-marker-secret' >> /etc/squid/squid.conf \
 && echo '/usr/sbin/squid -sYC' > /usr/local/lib/lab/start
