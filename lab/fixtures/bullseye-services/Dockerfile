# bullseye-services: Samba, needrestart and systemd-coredump on Debian 11.
#
# Debian's data no longer lists this release, so the four CVEs of this group
# have no row for it. The builds of samba, needrestart and systemd-coredump
# are the affected ones of the state "debian-11" in the dossiers. The answer
# is that the version is unknown, and never that the machine is not affected.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/bullseye-services/Dockerfile lab/fixtures
FROM debian:bullseye-20240904-slim@sha256:00558f781b91e90469812bad32002f311ab26ef241b4a1996f6600680ec82f5c

ARG SNAPSHOT=20240905T000000Z

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh \
        "snapshot.debian.org/archive/debian/$SNAPSHOT bullseye main" \
        "snapshot.debian.org/archive/debian-security/$SNAPSHOT bullseye-security main" \
        -- samba=2:4.13.13+dfsg-1~deb11u6 needrestart=3.5-4+deb11u3 systemd-coredump=247.3-7+deb11u6

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective
COPY --chmod=0755 needrestart/interpscan.pl /usr/local/bin/lab-interpscan
COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh debian-11

CMD ["sleep", "infinity"]
