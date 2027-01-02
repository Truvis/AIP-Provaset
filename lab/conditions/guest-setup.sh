#!/bin/sh
# Runs while a guest image is built: accounts, the start unit, no waiting for a network.
# Account "lab" has the groups that the installer of the distribution gives to the first account ($1).
# Account "plain" is a later account without any extra group.
set -e
for g in $(echo "$1" | tr , ' '); do getent group "$g" >/dev/null || G="$G $g"; done
[ -z "$G" ] || echo "groups not there and left out:$G"
have=$(for g in $(echo "$1" | tr , ' '); do getent group "$g" >/dev/null && echo "$g"; done | paste -sd,)
o=$(getent passwd 1000 | cut -d: -f1); [ -z "$o" ] || userdel -r "$o" 2>/dev/null || true
useradd -m -u 1000 -s /bin/bash ${have:+-G $have} lab
useradd -m -u 1001 -s /bin/bash plain
cat > /etc/systemd/system/provaset-ap.service <<'U'
[Unit]
Description=proof run
After=multi-user.target systemd-udev-settle.service
Wants=systemd-udev-settle.service
[Service]
Type=oneshot
StandardOutput=file:/dev/ttyS1
StandardError=file:/dev/ttyS1
ExecStart=/bin/sh -c 'mkdir -p /run/ap && tar -xf /dev/vdb -C /run/ap && exec sh /run/ap/start.sh'
ExecStopPost=/bin/sh -c 'sync; systemctl --force --force poweroff'
[Install]
WantedBy=graphical.target multi-user.target
U
sed -i 's/^After=multi-user.target /After=/' /etc/systemd/system/provaset-ap.service
systemctl enable provaset-ap.service 2>&1 | tail -1
for u in systemd-networkd-wait-online.service NetworkManager-wait-online.service apt-daily.timer apt-daily-upgrade.timer dnf-makecache.timer man-db.timer e2scrub_all.timer fstrim.timer motd-news.timer getty@tty1.service; do systemctl mask $u >/dev/null 2>&1 || true; done
: > /etc/machine-id
echo "LABEL=aproot / ext4 defaults 0 1" > /etc/fstab
