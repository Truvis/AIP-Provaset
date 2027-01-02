# focal-ssh-fips: Ubuntu 20.04 with the version of its FIPS build of openssh
# (CVE-2023-48795).
#
# Found by the breaker. The Ubuntu record in OSV has streams of its own for the
# FIPS builds. It lists 1:8.2p1-4ubuntu0.fips.0.2.1 as affected with no fix in
# "Ubuntu:Pro:FIPS:20.04:LTS". dpkg sorts it above 1:8.2p1-4ubuntu0.10, the fix
# of the normal stream.
#
# STAND-IN. Canonical gives the FIPS builds to subscribers only. The program is
# the affected build 1:8.2p1-4ubuntu0.9 of the normal stream, and the version in
# the package database is set to the one of the FIPS build. The scanner reads
# nothing else. Shown: the answer for that version.
#
# Nothing is started.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/focal-ssh-fips/Dockerfile lab/fixtures
FROM ubuntu:focal-20241011@sha256:8e5c4f0285ecbb4ead070431d29b576a530d3166df73ec44affc1cd27555141b

ARG SNAPSHOT=20231201T000000Z
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    set -eu; conf=/etc/apt/apt.conf.d/99lab-build; scheme=http; \
    { echo 'Acquire::Check-Valid-Until "false";'; echo 'APT::Install-Recommends "false";'; } > $conf; \
    if [ -s /run/lab/ca.crt ]; then scheme=https; echo 'Acquire::https::CAInfo "/run/lab/ca.crt";' >> $conf; fi; \
    if [ -n "${HTTPS_PROXY:-}" ]; then echo "Acquire::https::Proxy \"$HTTPS_PROXY\";" >> $conf; fi; \
    for suite in focal focal-updates; do echo "deb $scheme://snapshot.ubuntu.com/ubuntu/$SNAPSHOT $suite main"; done > /etc/apt/sources.list; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades \
        openssh-server=1:8.2p1-4ubuntu0.9 openssh-client=1:8.2p1-4ubuntu0.9; \
    rm -rf $conf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb; : > /etc/apt/sources.list; \
    useradd --create-home --shell /bin/sh labscan

RUN --network=none test "$(grep -c '^Version: 1:8.2p1-4ubuntu0.9$' /var/lib/dpkg/status)" = 3 \
 && sed -i 's/^Version: 1:8\.2p1-4ubuntu0\.9$/Version: 1:8.2p1-4ubuntu0.fips.0.2.1/' /var/lib/dpkg/status

CMD ["sleep", "infinity"]
