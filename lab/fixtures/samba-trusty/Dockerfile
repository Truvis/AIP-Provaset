# samba-trusty: Samba 4.1.6 on Ubuntu 14.04, one image per state of
# CVE-2020-1472.
#
# 2:4.1.6+dfsg-1ubuntu2 is the build of the release pocket. Two things are
# different from every later fixture:
#
#   smbd 4.1.6 ignores a value it does not know and starts with the default.
#   4.3.8 and later refuse the whole file.
#   The services are started by upstart, from /etc/init. There is no systemd.
#
# The TLS library of this release is too old for some proxies. So the packages
# are downloaded by apt of a later release, against the package list of this
# one. apt checks the signature of the archive there.
#
# All states share the layer with the packages. The build argument LAB_STATE
# in fixtures.yaml chooses the state (common/samba-state.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-trusty/Dockerfile lab/fixtures
FROM ubuntu:trusty@sha256:64483f3496c1373bfd55348e88694d1c4d0c9b660dee6bfef5e12f43b9933b30 AS trusty

FROM ubuntu:focal-20200423@sha256:238e696992ba9913d24cfc3727034985abd136e08ee3067982401acdc30cbf3f AS packages

ARG SAMBA_VERSION=2:4.1.6+dfsg-1ubuntu2
ARG PACKAGES="samba samba-common samba-common-bin samba-libs python-samba samba-dsdb-modules libwbclient0"

COPY --from=trusty /var/lib/dpkg/status /trusty/state/status

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    set -eu; cd /trusty; mkdir -p state/lists/partial cache/archives/partial; \
    scheme=http; conf=/trusty/apt.conf; proxy=${HTTPS_PROXY:-${https_proxy:-}}; \
    { echo 'Dir::Etc::SourceList "/trusty/sources.list"; Dir::Etc::SourceParts "/dev/null";'; \
      echo 'Dir::State "/trusty/state"; Dir::State::status "/trusty/state/status"; Dir::Cache "/trusty/cache";'; \
      echo 'APT::Install-Recommends "false"; Acquire::Retries "3"; APT::Sandbox::User "root";'; \
      if [ -s /run/lab/ca.crt ]; then echo 'Acquire::https::CAInfo "/run/lab/ca.crt";'; fi; \
      if [ -n "$proxy" ]; then echo "Acquire::https::Proxy \"$proxy\";"; fi; } > "$conf"; \
    if [ -s /run/lab/ca.crt ]; then scheme=https; fi; \
    echo "deb $scheme://archive.ubuntu.com/ubuntu trusty main" > sources.list; \
    export APT_CONFIG="$conf"; apt-get update; \
    pinned=; for p in $PACKAGES; do pinned="$pinned $p=$SAMBA_VERSION"; done; \
    apt-get install -y --download-only $pinned; ls cache/archives/*.deb

FROM ubuntu:trusty@sha256:64483f3496c1373bfd55348e88694d1c4d0c9b660dee6bfef5e12f43b9933b30

RUN --network=none --mount=type=bind,from=packages,source=/trusty/cache/archives,target=/run/lab/debs \
    set -eu; export DEBIAN_FRONTEND=noninteractive; dpkg -i /run/lab/debs/*.deb; \
    rm -rf /usr/share/doc/* /usr/share/man/* /usr/share/locale/*

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=u14-value-ignored
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
