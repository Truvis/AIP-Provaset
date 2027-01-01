# nginx-src-deb12: nginx 1.28.3 built from source into /usr/local/nginx on
# Debian 12. No package knows about it.
#
# nginx.org lists 1.28.3 as affected by CVE-2026-42945 and CVE-2026-9256. The
# compiler comes and goes in one layer. The build uses the default prefix and
# leaves out what the two CVEs do not need.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-src-deb12/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20260601T000000Z
ARG NGINX_VERSION=1.28.3
ARG NGINX_SHA256=2c96a946bfb0882a21744ed429770a2123ae1828c7c48665092993ddee91a918

ADD --checksum=sha256:$NGINX_SHA256 https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz /usr/local/src/nginx.tar.gz
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    set -e; \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        iproute2 procps libpcre2-8-0 gcc make libc6-dev libpcre2-dev; \
    mkdir /tmp/build; cd /tmp/build; \
    tar -xzf /usr/local/src/nginx.tar.gz --strip-components=1; \
    ./configure --without-http_gzip_module > /dev/null; \
    make -j2 > /dev/null; make install > /dev/null; \
    cd /; rm -r /tmp/build /usr/local/src/nginx.tar.gz; \
    apt-get purge -y --auto-remove gcc make libc6-dev libpcre2-dev > /dev/null; \
    /usr/local/nginx/sbin/nginx -v

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=prefix
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    LAB_CONF_DIR=/usr/local/nginx/conf LAB_START=/usr/local/nginx/sbin/nginx \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
