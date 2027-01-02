# nginx-two-builds: Debian's nginx 1.22.1 and an nginx 1.28.3 built from source
# into /usr/local/nginx on one machine. Counterexamples of the break step.
#
# nginx.org lists 1.28.3 as affected by CVE-2026-42945 and CVE-2026-9256. The
# build names its prefix, as most guides do, so "nginx -V" prints it. Which of
# the two runs, and which has the rules, is the state (LAB_PLACE).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-two-builds/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c AS source

ARG SNAPSHOT=20260608T000000Z
ARG SOURCE_VERSION=1.28.3
ARG SOURCE_SHA256=2c96a946bfb0882a21744ed429770a2123ae1828c7c48665092993ddee91a918

ADD --checksum=sha256:$SOURCE_SHA256 https://nginx.org/download/nginx-$SOURCE_VERSION.tar.gz /usr/local/src/nginx.tar.gz
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    set -e; \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" gcc make libc6-dev libpcre2-dev; \
    mkdir /tmp/build; cd /tmp/build; \
    tar -xzf /usr/local/src/nginx.tar.gz --strip-components=1; \
    ./configure --prefix=/usr/local/nginx --without-http_gzip_module > /dev/null; \
    make -j2 > /dev/null; make install > /dev/null

FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20260608T000000Z
ARG NGINX_VERSION=1.22.1-9+deb12u6

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "nginx=$NGINX_VERSION" "nginx-common=$NGINX_VERSION" iproute2 procps
COPY --from=source /usr/local/nginx /usr/local/nginx

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=other-build
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
