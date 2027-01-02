# samba-bionic: Samba 4.7.6 on Ubuntu 18.04, one image per state of
# CVE-2020-1472.
#
# 2:4.7.6+dfsg~ubuntu-0ubuntu2 is the build of the release pocket. Its default
# of "server schannel" is auto, so a domain controller is exposed when nobody
# has set anything. It is affected by CVE-2025-10230 as well.
#
# All states share the layer with the packages. The build argument LAB_STATE
# in fixtures.yaml chooses the state (common/samba-state.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-bionic/Dockerfile lab/fixtures
FROM ubuntu:bionic-20180426@sha256:c8c275751219dadad8fa56b3ac41ca6cb22219ff117ca98fe82b42f24e1ba64e

ARG SAMBA_VERSION=2:4.7.6+dfsg~ubuntu-0ubuntu2
ARG PACKAGES="samba samba-common samba-common-bin samba-libs python-samba samba-dsdb-modules libwbclient0"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh "archive.ubuntu.com/ubuntu bionic main" -- $pinned

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=u18-dc-default
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
