# A machine with the four servers of lab/servers, for AlmaLinux 9. It runs systemd.
ARG BASE=almalinux:9
FROM ${BASE}
# proxy.crt is the certificate of a proxy, for a builder behind one. It need not be there.
COPY rhel.Dockerfile proxy.cr[t] /etc/pki/ca-trust/source/anchors/
RUN rm /etc/pki/ca-trust/source/anchors/rhel.Dockerfile && update-ca-trust \
 && dnf -q -y --setopt=install_weak_deps=False install systemd dbus-broker iproute procps-ng util-linux openssl \
      rsyslog rsyslog-gnutls rsyslog-relp dnsmasq avahi avahi-tools mariadb-server mariadb-connect-engine > /dev/null \
 && dnf -q clean all && rm -rf /usr/share/doc /usr/share/man /etc/pki/ca-trust/source/anchors/proxy.crt \
 && systemctl enable rsyslog dnsmasq avahi-daemon mariadb
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
