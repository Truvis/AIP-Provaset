# squid-alpine: Squid 6.12 on Alpine 3.22, affected by CVE-2025-62168.
#
# The project lists 6.x up to 6.14 as affected. The secdb of Alpine 3.22 has
# no entry for this CVE, so no row covers the release.
#
# Alpine keeps only the newest build of a package per branch. When 3.22 gets
# another one, this build fails, and the reason for the fixture may be gone.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/squid-alpine/Dockerfile lab/fixtures
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

ARG SQUID_VERSION=6.12-r0

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache "squid=$SQUID_VERSION"

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=packaged
RUN --network=none \
    --mount=type=bind,source=common/squid-state.sh,target=/run/lab/squid-state.sh \
    sh /run/lab/squid-state.sh "$LAB_PLACE"
