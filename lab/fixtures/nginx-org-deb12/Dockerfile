# nginx-org-deb12: the packages of nginx.org on Debian 12.
#
# They are called "nginx", like Debian's source package, and nginx-common is
# not installed. A row on Debian's source package compares these versions with
# Debian's fixed version, which has nothing to do with them.
#
#   1.28.3   affected by CVE-2026-42945 and CVE-2026-9256
#   1.30.1   fixes CVE-2026-42945 only
#   1.31.0   the same, mainline branch
#   1.31.1   fixes both, mainline branch
#   1.30.9   fixes both
#
# The package files come from the pool of the publisher. Their checksums are
# the ones in its package index.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-org-deb12/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG NGINX_URL=https://nginx.org/packages/debian/pool/nginx/n/nginx/nginx_1.28.3-1~bookworm_amd64.deb
ARG NGINX_SHA256=ed684ff9b10a05c79097e0947405c0c82c1715579e06efc18d04e9d2199ec157
ARG SNAPSHOT=20260601T000000Z

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        iproute2 procps libssl3 libcrypt1 libpcre2-8-0 zlib1g sysvinit-utils

ADD --checksum=sha256:$NGINX_SHA256 $NGINX_URL /usr/local/lib/lab/nginx.deb
RUN --network=none dpkg -i /usr/local/lib/lab/nginx.deb && rm /usr/local/lib/lab/nginx.deb

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    LAB_START="/usr/sbin/nginx -c /etc/nginx/nginx.conf" \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
