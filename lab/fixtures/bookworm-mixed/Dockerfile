# bookworm-mixed: Debian 12 with the openssh of Debian 13 while that was testing
# (CVE-2023-48795).
#
# Found by the breaker. os-release names the older release, and the affected
# program comes from the newer one, as after "apt install -t <newer>" or a
# release upgrade that stopped half way. Its version sorts above the fix of the
# older release, although it does not hold the fix: the bound of one release
# says nothing about a build of another.
#
# openssh 1:9.4p1-1 is the build of trixie on 2023-12-01. It is fixed there in
# 1:9.6p1-1, and in Debian 12 in 1:9.2p1-2+deb12u2.
#
# Nothing is started. The state is the package database and the program.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/bookworm-mixed/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh trixie 20231201T000000Z \
        openssh-server=1:9.4p1-1 openssh-client=1:9.4p1-1 \
 && useradd --create-home --shell /bin/sh labscan

CMD ["sleep", "infinity"]
