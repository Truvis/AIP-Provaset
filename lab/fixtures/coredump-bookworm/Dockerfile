# coredump-bookworm: systemd-coredump on Debian 12, for CVE-2025-4598.
#
#   252.36-1~deb12u1      affected
#   252.38-1~deb12u1      the fix in the Debian tracker (DSA-5931-1)
#   254.22-1~bpo12+1      backport without the fix. It sorts above 252.38
#   254.26-1~bpo12+1      backport with the fix
#
# The helper is a package of its own here. One state has systemd without it,
# which is the usual Debian machine.
#
# The live values of fs.suid_dumpable and kernel.core_pattern belong to the
# machine that runs the lab and are neither set nor checked. What the files
# would set at the next boot is read with systemd-sysctl (lab-next-boot).
# procps is there because it brings /etc/sysctl.conf, as on every normal
# installation. systemd has a link to that file.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/coredump-bookworm/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20250401T000000Z
ARG SYSTEMD_VERSION=252.36-1~deb12u1
ARG PACKAGES="systemd systemd-coredump"
# bookworm-backports for the two backports.
ARG TARGET=""

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p=$SYSTEMD_VERSION"; done; \
    LAB_TRIM=1 LAB_TARGET="$TARGET" sh /run/lab/apt-archive.sh \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bookworm main" \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bookworm-backports main" \
        "snapshot.debian.org/archive/debian-security/$SNAPSHOT bookworm-security main" \
        -- $pinned procps

COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

ARG LAB_STATE=default-on
RUN --network=none --mount=type=bind,source=common/coredump-state.sh,target=/run/lab/coredump-state.sh \
    sh /run/lab/coredump-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
