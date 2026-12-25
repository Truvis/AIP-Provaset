# A machine to try the scripts on: a fresh system with systemd, sudo and an SSH
# server, and nothing of Provaset or Docker. It is not a virtual machine: it
# shares the kernel of its host. run.sh builds and starts it.
#
#   docker build --build-arg BASE=ubuntu:24.04 -t provaset-kit/ubuntu lab/console_kit

ARG BASE=ubuntu:24.04
FROM ${BASE}

ARG HTTPS_PROXY=
# With a proxy that takes https only, the package lists have to be read over https.
RUN --mount=type=secret,id=build_ca,mode=0444 \
    set -eu; \
    if [ -s /run/secrets/build_ca ]; then \
        printf 'Acquire::https::Proxy "%s";\nAcquire::https::CAInfo "/run/secrets/build_ca";\nAcquire::https::Verify-Peer "true";\n' "$HTTPS_PROXY" >/etc/apt/apt.conf.d/99kit; \
        find /etc/apt -name '*.sources' -o -name 'sources.list' | xargs sed -i 's#http://#https://#g'; \
    fi; \
    apt-get update -q; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
        systemd systemd-sysv dbus sudo openssh-server openssh-client iproute2 procps ca-certificates cron e2fsprogs python3; \
    rm -rf /var/lib/apt/lists/* /etc/apt/apt.conf.d/99kit; \
    useradd -m -s /bin/bash tester; \
    echo 'tester ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/tester; \
    systemctl mask systemd-udevd.service systemd-networkd.service systemd-resolved.service getty.target console-getty.service || true

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
