# samba-trixie: Samba on Debian 13, for CVE-2025-10230.
#
#   2:4.22.4+dfsg-1~deb13u1       affected
#   2:4.22.6+dfsg-0+deb13u1       the fix in the Debian tracker
#
# On this release the daemon /usr/sbin/samba is in the package samba-ad-dc and
# the flawed module in the package samba. One state leaves samba-ad-dc out.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-trixie/Dockerfile lab/fixtures
FROM debian:trixie-20250908-slim@sha256:c2880112cc5c61e1200c26f106e4123627b49726375eb5846313da9cca117337

ARG SNAPSHOT=20250920T000000Z
ARG SAMBA_VERSION=2:4.22.4+dfsg-1~deb13u1
ARG PACKAGES="samba samba-common samba-common-bin samba-libs libwbclient0"
ARG MORE_PACKAGES="samba-ad-dc python3-samba samba-dsdb-modules winbind"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    set -eu; pinned=; for p in $PACKAGES $MORE_PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh \
        "snapshot.debian.org/archive/debian/$SNAPSHOT trixie main" \
        "snapshot.debian.org/archive/debian-security/$SNAPSHOT trixie-security main" \
        -- $pinned

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=dc-wins-hook
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
