# needrestart: needrestart on Debian 12, one image per state of CVE-2024-48990.
#
#   3.6-4+deb12u1     affected
#   3.6-4+deb12u2     the fix in the Debian tracker (DSA-5815-1)
#   3.8-2~bpo12+1     backport, has the fix
#   3.7-3             affected, from Debian testing. It needs nothing else from
#                     there, so the machine still says that it is Debian 12
#
# The states differ in Perl configuration files. "lab-interpscan" evaluates
# them the way needrestart does and prints the setting that results. The
# interpreter scan itself is never run in the lab.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/needrestart/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20241110T000000Z
ARG NEEDRESTART_VERSION=3.6-4+deb12u1
# One more suite of the same snapshot, for a package from another release.
# Everything else still comes from bookworm.
ARG EXTRA_SUITE=""

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    LAB_TRIM=1 LAB_TARGET="${EXTRA_SUITE:+bookworm}" sh /run/lab/apt-archive.sh \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bookworm main" \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bookworm-backports main" \
        "snapshot.debian.org/archive/debian-security/$SNAPSHOT bookworm-security main" \
        ${EXTRA_SUITE:+"snapshot.debian.org/archive/debian/$SNAPSHOT $EXTRA_SUITE main"} \
        -- "needrestart=$NEEDRESTART_VERSION"

COPY --chmod=0755 needrestart/interpscan.pl /usr/local/bin/lab-interpscan

ARG LAB_STATE=default
RUN --network=none --mount=type=bind,source=needrestart/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
