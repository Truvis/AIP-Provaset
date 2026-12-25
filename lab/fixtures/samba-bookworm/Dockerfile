# samba-bookworm: Samba on Debian 12, one image per state of CVE-2025-10230.
#
#   2:4.17.12+dfsg-0+deb12u2               affected
#   2:4.17.12+dfsg-0+deb12u3               the fix in the Debian tracker
#   2:4.22.4+dfsg-1~deb13u1~bpo12+1        backport without the fix. It sorts
#                                          above deb12u3
#   2:4.22.6+dfsg-0+deb13u1~bpo12+1        backport with the fix
#
# None of them is affected by CVE-2020-1472.
#
# All states of one build share the layer with the packages. The build
# arguments in fixtures.yaml choose the build and the state
# (common/samba-state.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-bookworm/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20250920T000000Z
ARG SAMBA_VERSION=2:4.17.12+dfsg-0+deb12u2
ARG PACKAGES="samba samba-common samba-common-bin samba-libs python3-samba samba-dsdb-modules libwbclient0"
# bookworm-backports for the two backports.
ARG TARGET=""

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; \
    LAB_TRIM=1 LAB_TARGET="$TARGET" sh /run/lab/apt-archive.sh \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bookworm main" \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bookworm-backports main" \
        "snapshot.debian.org/archive/debian-security/$SNAPSHOT bookworm-security main" \
        -- $pinned

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=dc-wins-hook
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
