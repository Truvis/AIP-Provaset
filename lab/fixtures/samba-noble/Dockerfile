# samba-noble: Samba 4.19.5 on Ubuntu 24.04, affected by CVE-2025-10230.
#
# 2:4.19.5+dfsg-4ubuntu9 is the build of the release pocket. Ubuntu's data does
# not name this release for CVE-2020-1472, so there is no row for that one.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-noble/Dockerfile lab/fixtures
FROM ubuntu:noble-20240423@sha256:562456a05a0dbd62a671c1854868862a4687bf979a96d48ae8e766642cd911e8

ARG SAMBA_VERSION=2:4.19.5+dfsg-4ubuntu9
ARG PACKAGES="samba samba-common samba-common-bin samba-libs python3-samba samba-dsdb-modules libwbclient0"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh "archive.ubuntu.com/ubuntu noble main" -- $pinned

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=dc-wins-hook
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
