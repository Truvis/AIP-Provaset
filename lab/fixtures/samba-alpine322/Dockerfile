# samba-alpine322: Samba 4.21.9 on Alpine 3.22, fixed for CVE-2025-10230.
#
# The flawed module is in the package samba-dc-libs. Alpine's data names
# 4.21.9-r0 as the fix. An affected build of this release cannot be installed
# any more, because Alpine keeps only the newest build of a package. For the
# same reason this one goes away when Alpine 3.22 gets a newer build.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-alpine322/Dockerfile lab/fixtures
FROM alpine:3.22.2@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412

ARG SAMBA_VERSION=4.21.9-r1

# apk reads HTTPS_PROXY from the environment. A CA bundle mounted as the
# BuildKit secret "lab_ca" is trusted for the build only.
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache "samba-dc=$SAMBA_VERSION" "samba-dc-libs=$SAMBA_VERSION" \
        "samba-common-tools=$SAMBA_VERSION" \
 && rm -rf /usr/lib/python3*/site-packages/samba/tests

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=alpine-322
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
