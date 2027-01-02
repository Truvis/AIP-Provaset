# squid-deb12: Squid 5.7 on Debian 12 (CVE-2025-62168), one image per state.
#
#   5.7-2+deb12u3   the last build before the fix
#   5.7-2+deb12u4   the fix in the Debian tracker
#
# The flaw is on by default. "email_err_data off" switches it off, and Squid
# has several ways to write that and to not mean it. The configurations are
# in squid-rules, common/squid-state.sh puts them in place.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-deb12/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20250825T000000Z
ARG PACKAGES="squid=5.7-2+deb12u3 squid-common=5.7-2+deb12u3"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" iproute2 procps $PACKAGES

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=packaged
ARG LAB_RULES=""
RUN --network=none \
    --mount=type=bind,source=squid-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/squid-state.sh,target=/run/lab/squid-state.sh \
    sh /run/lab/squid-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
