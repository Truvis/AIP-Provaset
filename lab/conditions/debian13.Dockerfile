# Debian 13 with one build of its kernel and every part of it, for the proofs of conditions (README.md).
FROM debian:13
ARG BUILD
COPY guest-setup.sh /tmp/
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d && export DEBIAN_FRONTEND=noninteractive \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd-sysv udev dbus kmod iproute2 iptables openssh-server procps initramfs-tools zstd python3 \
  btrfs-progs xfsprogs nfs-kernel-server ksmbd-tools cifs-utils iw fuse3 ipvsadm util-linux-extra e2fsprogs mount mawk >/dev/null \
 && printf 'MODULES=list\nCOMPRESS=zstd\nCOMPRESSLEVEL=1\n' > /etc/initramfs-tools/conf.d/ap && printf 'virtio_pci\nvirtio_blk\next4\n' >> /etc/initramfs-tools/modules \
 && apt-get install -y -qq --no-install-recommends "linux-image-${BUILD%-*}+deb13-amd64=$BUILD" >/dev/null \
 && systemctl disable nfs-server rpcbind ksmbd ssh >/dev/null 2>&1; sh /tmp/guest-setup.sh cdrom,floppy,audio,dip,video,plugdev,users,netdev \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man /usr/share/locale && dpkg-query -W 'linux-image*' && ls /boot
