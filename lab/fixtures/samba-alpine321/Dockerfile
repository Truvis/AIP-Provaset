# samba-alpine321: Samba 4.20.6 on Alpine 3.21, for CVE-2025-10230.
#
# Alpine's data has no entry of this CVE for release 3.21, and Samba says that
# all versions since 4.0 have the flaw. No row is no statement, so the answer
# is that the version is unknown.
#
# Alpine keeps only the newest build of a package. This one can go away as
# long as the release gets updates (until November 2026 by Alpine's plan).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-alpine321/Dockerfile lab/fixtures
FROM alpine:3.21.5@sha256:5405e8f36ce1878720f71217d664aa3dea32e5e5df11acbf07fc78ef5661465b

ARG SAMBA_VERSION=4.20.6-r1

# apk reads HTTPS_PROXY from the environment. A CA bundle mounted as the
# BuildKit secret "lab_ca" is trusted for the build only.
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache "samba-dc=$SAMBA_VERSION" "samba-dc-libs=$SAMBA_VERSION" \
        "samba-common-tools=$SAMBA_VERSION" \
 && rm -rf /usr/lib/python3*/site-packages/samba/tests

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=alpine-321
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
