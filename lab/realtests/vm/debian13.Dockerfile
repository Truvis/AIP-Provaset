# Debian 13 with its newest kernel, which knows kernel.io_uring_disabled.
FROM debian:13
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d && export DEBIAN_FRONTEND=noninteractive \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd-sysv udev dbus kmod iproute2 openssh-server procps initramfs-tools zstd >/dev/null 2>&1 \
 && printf 'MODULES=list\nCOMPRESS=zstd\nCOMPRESSLEVEL=1\n' > /etc/initramfs-tools/conf.d/rt && printf 'virtio_pci\nvirtio_blk\next4\n' >> /etc/initramfs-tools/modules \
 && apt-get install -y -qq --no-install-recommends linux-image-amd64 >/dev/null 2>&1 && mkdir -p /keep && cp /boot/vmlinuz-* /keep/new.vmlinuz && cp /boot/initrd.img-* /keep/new.initrd \
 && rm -rf /usr/lib/modules/*/kernel/drivers/gpu /usr/lib/modules/*/kernel/drivers/net/wireless /usr/lib/modules/*/kernel/drivers/net/ethernet /usr/lib/modules/*/kernel/drivers/media /usr/lib/modules/*/kernel/drivers/infiniband /usr/lib/modules/*/kernel/drivers/scsi /usr/lib/modules/*/kernel/drivers/staging /usr/lib/modules/*/kernel/sound /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man /usr/share/locale /boot/*
COPY guest.sh /tmp/
RUN sh /tmp/guest.sh && rm /tmp/guest.sh && ls -la /keep && dpkg-query -W 'linux-image*'
