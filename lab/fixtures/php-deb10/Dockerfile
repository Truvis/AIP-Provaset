# php-deb10: PHP-FPM 7.3 behind nginx on Debian 10 (CVE-2019-11043), one
# image per state.
#
#   7.3.9-1~deb10u1    the last build before the fix
#   7.3.11-1~deb10u1   the fix (DSA-4553-1)
#
# The condition of this CVE is a setting of the web server. The rules come
# from nginx-rules/CVE-2019-11043, common/php-state.sh puts them in place. No
# fixture gets a request for a PHP file, and there is no PHP file.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-deb10/Dockerfile lab/fixtures
FROM debian:buster-20190910-slim@sha256:80cc84d66e12d590d2f82ed7e57f906a89f8d10c5b9d7be23ed04e5c6dbb865b

ARG SNAPSHOT=20191015T000000Z
ARG PHP_PACKAGES="php7.3-fpm=7.3.9-1~deb10u1"
ARG WEB_PACKAGES="nginx=1.14.2-2+deb10u1 nginx-common=1.14.2-2+deb10u1"

# The security archive of Debian 10 calls its suite buster/updates, the one
# of later releases <name>-security.
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sed 's|\$suite-security|$suite/updates|' /run/lab/apt-snapshot.sh > /tmp/apt.sh \
 && sh /tmp/apt.sh buster "$SNAPSHOT" iproute2 procps $PHP_PACKAGES \
 && rm /tmp/apt.sh
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    if [ -n "$WEB_PACKAGES" ]; then \
        sed 's|\$suite-security|$suite/updates|' /run/lab/apt-snapshot.sh > /tmp/apt.sh \
     && sh /tmp/apt.sh buster "$SNAPSHOT" $WEB_PACKAGES \
     && rm /tmp/apt.sh; \
    fi

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=pattern-of-red-hat.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/php-state.sh,target=/run/lab/php-state.sh \
    sh /run/lab/php-state.sh "$LAB_PLACE" "/run/lab/rules/CVE-2019-11043/$LAB_RULES"
