# squid-usr-local: a Squid in /usr/local/squid on Debian 12 that no package
# knows (CVE-2025-62168).
#
# The state is a build from source. Building Squid takes many minutes, so the
# program is the one of Debian's affected package 5.7-2+deb12u3, moved to the
# default prefix of a source build. Then the packages are removed. Squid runs
# with its own squid.conf, which does not have the setting.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-usr-local/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20250825T000000Z
ARG SQUID_VERSION=5.7-2+deb12u3

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    set -e; \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" iproute2 procps \
        "squid=$SQUID_VERSION" "squid-common=$SQUID_VERSION"; \
    p=/usr/local/squid; mkdir -p $p/sbin $p/etc $p/share $p/var/logs; \
    cp -p /usr/sbin/squid $p/sbin/squid; \
    cp -rL /usr/share/squid/errors /usr/share/squid/icons /usr/share/squid/mime.conf $p/share/; \
    cp -rp /usr/lib/squid $p/libexec; \
    dpkg --purge squid squid-common squid-langpack; \
    rm -rf /etc/squid /var/log/squid /var/spool/squid /etc/systemd/system/squid.service.d; \
    chown proxy:proxy $p/var/logs

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

RUN --network=none set -e; p=/usr/local/squid; \
    printf '%s\n' 'visible_hostname lab' 'http_port 3128' 'http_access deny all' \
        "pid_filename $p/var/squid.pid" "access_log none" "cache_log $p/var/logs/cache.log" \
        "error_directory $p/share/errors/en" "icon_directory $p/share/icons" "mime_table $p/share/mime.conf" \
        "unlinkd_program $p/libexec/unlinkd" "logfile_daemon $p/libexec/log_file_daemon" \
        'pinger_enable off' 'cachemgr_passwd lab-marker-secret offline_toggle' > $p/etc/squid.conf; \
    mkdir -p /usr/local/lib/lab; \
    echo "$p/sbin/squid -YC -f $p/etc/squid.conf" > /usr/local/lib/lab/start
