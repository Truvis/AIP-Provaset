# nginx-deb12: Debian's own nginx 1.22.1 on Debian 12, one image per state of
# CVE-2026-42945 and CVE-2026-9256.
#
#   1.22.1-9+deb12u6   affected by both
#   1.22.1-9+deb12u7   the fix of CVE-2026-42945 in the Debian tracker
#   1.22.1-9+deb12u8   the fix of CVE-2026-9256 in the Debian tracker
#
# All states share the layers with the packages. The build arguments in
# fixtures.yaml choose the version, the rules (nginx-rules) and the place
# (common/nginx-state.sh). The rules are configurations that the vendors name
# as the condition. No fixture gets a request that reaches them.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-deb12/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20260601T000000Z
ARG NGINX_VERSION=1.22.1-9+deb12u6
# More packages, for example a module.
ARG PACKAGES=""
# An older version that is installed first and then updated. Its server binary
# is kept for the state where the old process still runs.
ARG LAB_OLD_VERSION=""

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    if [ -n "$LAB_OLD_VERSION" ]; then \
        sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
            "nginx=$LAB_OLD_VERSION" "nginx-common=$LAB_OLD_VERSION" \
     && install -D -m 0755 /usr/sbin/nginx /usr/local/lib/lab/nginx-old; \
    fi \
 && sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "nginx=$NGINX_VERSION" \
        "nginx-common=$NGINX_VERSION" \
        iproute2 procps $PACKAGES

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
