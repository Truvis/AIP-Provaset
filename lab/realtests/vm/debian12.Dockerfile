# Debian 12 with two kernels of its own: the one of October 2023 and the newest. vm/start.sh
# chooses which one starts.
FROM debian:12
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d && export DEBIAN_FRONTEND=noninteractive \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd-sysv udev dbus kmod iproute2 openssh-server procps initramfs-tools zstd >/dev/null 2>&1 \
 && printf 'MODULES=list\nCOMPRESS=zstd\nCOMPRESSLEVEL=1\n' > /etc/initramfs-tools/conf.d/rt && printf 'virtio_pci\nvirtio_blk\next4\n' >> /etc/initramfs-tools/modules \
 && apt-get install -y -qq --no-install-recommends linux-image-amd64 >/dev/null 2>&1 && mkdir -p /keep && cp /boot/vmlinuz-* /keep/new.vmlinuz && cp /boot/initrd.img-* /keep/new.initrd && rm -rf /lib/modules/*/kernel/drivers/gpu /lib/modules/*/kernel/drivers/net/wireless /lib/modules/*/kernel/drivers/net/ethernet /lib/modules/*/kernel/drivers/media /lib/modules/*/kernel/drivers/infiniband /lib/modules/*/kernel/drivers/scsi /lib/modules/*/kernel/drivers/staging /lib/modules/*/kernel/sound && apt-get clean
RUN export DEBIAN_FRONTEND=noninteractive && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20231101T000000Z bookworm main' > /etc/apt/sources.list.d/old.list && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends linux-image-6.1.0-13-amd64=6.1.55-1 >/dev/null 2>&1 && cp /boot/vmlinuz-6.1.0-13-amd64 /keep/old.vmlinuz && cp /boot/initrd.img-6.1.0-13-amd64 /keep/old.initrd \
 && rm -rf /lib/modules/6.1.0-13-amd64/kernel/drivers/gpu /lib/modules/6.1.0-13-amd64/kernel/drivers/net/wireless /lib/modules/6.1.0-13-amd64/kernel/drivers/net/ethernet /lib/modules/6.1.0-13-amd64/kernel/drivers/media /lib/modules/6.1.0-13-amd64/kernel/drivers/infiniband /lib/modules/6.1.0-13-amd64/kernel/drivers/scsi /lib/modules/6.1.0-13-amd64/kernel/drivers/staging /lib/modules/6.1.0-13-amd64/kernel/sound /etc/apt/sources.list.d/old.list /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man /usr/share/locale /boot/*
COPY guest.sh /tmp/
RUN sh /tmp/guest.sh && rm /tmp/guest.sh && ls -la /keep && dpkg-query -W 'linux-image*'
