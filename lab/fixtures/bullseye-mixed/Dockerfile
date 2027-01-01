# bullseye-mixed: Debian 11 with the telnetd of Debian 12
# (CVE-2026-24061).
#
# Found by the breaker. os-release names the older release, and the affected
# program comes from the newer one, as after "apt install -t <newer>" or a
# release upgrade that stopped half way. Its version sorts above the fix of the
# older release, although it does not hold the fix: the bound of one release
# says nothing about a build of another.
#
# inetutils 2:2.4-2+deb12u1 is the build of bookworm on 2026-01-15. It is fixed
# there in 2:2.4-2+deb12u2, and in Debian 11 in 2:2.0-1+deb11u4. libc6 comes
# along from bookworm, base-files and so os-release do not.
#
# Nothing is started. The state is the package database and the program.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/bullseye-mixed/Dockerfile lab/fixtures
FROM debian:bullseye-20240904-slim@sha256:00558f781b91e90469812bad32002f311ab26ef241b4a1996f6600680ec82f5c

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm 20260115T000000Z \
        inetutils-telnetd=2:2.4-2+deb12u1 inetutils-inetd=2:2.4-2+deb12u1 \
 && useradd --create-home --shell /bin/sh labscan

CMD ["sleep", "infinity"]
