# A machine with the four servers of lab/servers, for AlmaLinux 9. It runs systemd.
ARG BASE=almalinux:9
FROM ${BASE}
# The certificate of a proxy, when the builder is behind one. An empty file is fine.
COPY proxy.crt /etc/pki/ca-trust/source/anchors/proxy.crt
RUN update-ca-trust \
 && dnf -q -y --setopt=install_weak_deps=False install systemd dbus-broker iproute procps-ng rsyslog rsyslog-gnutls rsyslog-relp rsyslog-mmanon dnsmasq avahi avahi-tools mariadb-server mariadb-connect-engine > /dev/null 2>&1 \
 || dnf -q -y --setopt=install_weak_deps=False install systemd dbus-broker iproute procps-ng rsyslog rsyslog-gnutls rsyslog-relp dnsmasq avahi avahi-tools mariadb-server \
 ; dnf -q clean all ; rm -rf /usr/share/doc /usr/share/man /etc/pki/ca-trust/source/anchors/proxy.crt ; rpm -q rsyslog dnsmasq avahi mariadb-server \
 && systemctl enable rsyslog dnsmasq avahi-daemon mariadb
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
