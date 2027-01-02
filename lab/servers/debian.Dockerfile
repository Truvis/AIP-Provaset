# A machine with the four servers of lab/servers, for Debian and Ubuntu. It runs systemd.
ARG BASE=debian:13
FROM ${BASE}
ARG MORE=
# Nothing starts while packages are installed.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod 755 /usr/sbin/policy-rc.d \
 && apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus iproute2 procps openssl \
      rsyslog rsyslog-gnutls rsyslog-relp dnsmasq avahi-daemon avahi-utils mariadb-server mariadb-plugin-connect ${MORE} > /dev/null \
 && rm -rf /var/lib/apt/lists/* /usr/sbin/policy-rc.d /usr/share/doc /usr/share/man \
 && systemctl mask systemd-resolved.service systemd-udevd.service > /dev/null 2>&1
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
