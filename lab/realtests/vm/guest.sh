#!/bin/sh
# Runs while a guest is built: the account of the scan, the network of the emulator, and a
# key that comes with the start (vm/start.sh puts it on a disk of its own).
set -e
useradd -m -u 1001 -s /bin/bash scan
mkdir -p /etc/systemd/network /etc/systemd/system/ssh.service.d
printf '[Match]\nType=ether\n[Network]\nAddress=10.0.2.15/24\nGateway=10.0.2.2\n' > /etc/systemd/network/10-rt.network
systemctl enable systemd-networkd ssh >/dev/null 2>&1
cat > /etc/systemd/system/rt-key.service <<'U'
[Unit]
Description=key of the lab
Before=ssh.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ssh-keygen -A; for u in /root /home/scan; do mkdir -p $u/.ssh; head -c 400 /dev/vdb | tr -d "\\0" > $u/.ssh/authorized_keys; chmod 700 $u/.ssh; done; chown -R scan /home/scan/.ssh'
[Install]
WantedBy=multi-user.target
U
systemctl enable rt-key.service >/dev/null 2>&1
# The journal of Debian switches the audit trail of the kernel off when it starts. Where it is on,
# as on every Red Hat system, a question to the kernel can leave lines there, so here it is on.
mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\nAudit=yes\n' > /etc/systemd/journald.conf.d/audit.conf
for u in apt-daily.timer apt-daily-upgrade.timer man-db.timer e2scrub_all.timer fstrim.timer systemd-networkd-wait-online.service getty@tty1.service; do systemctl mask $u >/dev/null 2>&1 || true; done
: > /etc/machine-id
echo 'LABEL=rtroot / ext4 defaults 0 1' > /etc/fstab
