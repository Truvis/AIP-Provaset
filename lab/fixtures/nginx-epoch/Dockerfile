# nginx-epoch: Debian's nginx 1.22.1-9+deb12u6, packed again with an epoch in
# the version (1:1.22.1-9+deb12u6). Counterexample of the break step.
#
# People who keep a rebuild of their own raise the epoch so that the package
# manager prefers it. The program is the affected one. The packages are made
# here from the files of the installed ones.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-epoch/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20260601T000000Z
ARG NGINX_VERSION=1.22.1-9+deb12u6

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "nginx=$NGINX_VERSION" "nginx-common=$NGINX_VERSION" iproute2 procps

RUN --network=none set -e; umask 022; mkdir /tmp/e; cd /tmp/e; \
    for p in nginx nginx-common; do \
        mkdir -p "$p/DEBIAN"; \
        dpkg-query -W -f 'Package: ${Package}\nSource: nginx\nVersion: 1:${Version}\nArchitecture: ${Architecture}\nMaintainer: lab <lab@invalid>\nDescription: rebuild with an epoch\n' "$p" > "$p/DEBIAN/control"; \
        for f in $(dpkg -L "$p"); do \
            if [ -d "$f" ]; then mkdir -p "$p$f"; elif [ -e "$f" ]; then mkdir -p "$p$(dirname "$f")"; cp -a "$f" "$p$f"; fi; \
        done; \
        dpkg-deb -b "$p" "$p.deb" > /dev/null; \
    done; \
    dpkg -i nginx-common.deb nginx.deb; cd /; rm -r /tmp/e; nginx -v

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
