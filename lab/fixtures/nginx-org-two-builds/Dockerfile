# nginx-org-two-builds: the package nginx 1.28.3 of nginx.org runs, and a newer
# program 1.30.9 that does not run lies in /usr/local/sbin, which comes first
# in PATH. Counterexample of the break step.
#
# "nginx -v" asks the first program in PATH. The newer one is taken out of the
# package 1.30.9 of nginx.org and stands for one that somebody put there.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-org-two-builds/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20260601T000000Z

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        iproute2 procps libssl3 libcrypt1 libpcre2-8-0 zlib1g sysvinit-utils

ADD --checksum=sha256:ed684ff9b10a05c79097e0947405c0c82c1715579e06efc18d04e9d2199ec157 \
    https://nginx.org/packages/debian/pool/nginx/n/nginx/nginx_1.28.3-1~bookworm_amd64.deb /usr/local/lib/lab/nginx.deb
ADD --checksum=sha256:14992c793dee134b6b9d7ac62adf68ef99667e3dc7d475e4283f6397bbd6275b \
    https://nginx.org/packages/debian/pool/nginx/n/nginx/nginx_1.30.9-1~bookworm_amd64.deb /usr/local/lib/lab/newer.deb
RUN --network=none dpkg -i /usr/local/lib/lab/nginx.deb \
 && dpkg-deb -x /usr/local/lib/lab/newer.deb /tmp/newer \
 && install -m 0755 /tmp/newer/usr/sbin/nginx /usr/local/sbin/nginx \
 && rm -r /tmp/newer /usr/local/lib/lab/nginx.deb /usr/local/lib/lab/newer.deb

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    LAB_START="/usr/sbin/nginx -c /etc/nginx/nginx.conf" \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
