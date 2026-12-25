# samba-focal: Samba 4.11.6 on Ubuntu 20.04, one image per state of
# CVE-2020-1472.
#
# The build decides the default of "server schannel": from 4.8 on it is yes,
# so an affected domain controller is not exposed unless somebody sets it.
#
#   2:4.11.6+dfsg-0ubuntu1     release pocket, affected by CVE-2020-1472 and
#                              by CVE-2025-10230
#   2:4.11.6+dfsg-0ubuntu1.5   the fix of CVE-2020-1472 (USN-4510-1). It has
#                              no fix of CVE-2025-10230
#
# All states share the layer with the packages. The build arguments in
# fixtures.yaml choose the build, the packages and the state
# (common/samba-state.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-focal/Dockerfile lab/fixtures
FROM ubuntu:focal-20200423@sha256:238e696992ba9913d24cfc3727034985abd136e08ee3067982401acdc30cbf3f

ARG SAMBA_VERSION=2:4.11.6+dfsg-0ubuntu1
ARG PACKAGES="samba samba-common samba-common-bin samba-libs python3-samba samba-dsdb-modules libwbclient0"
# A list of package files to install instead of PACKAGES, see apt-archive.sh.
ARG DEBS=""

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    --mount=type=bind,source=samba-focal,target=/run/lab/here \
    set -eu; pinned=; \
    if [ -n "$DEBS" ]; then export LAB_DEBS="/run/lab/here/$DEBS"; \
    else for p in $PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; fi; \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh "archive.ubuntu.com/ubuntu focal main" -- $pinned

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=u20-dc-default
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
