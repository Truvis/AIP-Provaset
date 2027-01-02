# Devices: what a card in the machine, a card that is not there, and a plug do to the parts of the kernel.
L() { cut -d' ' -f1 /proc/modules | grep -E "^($1)$" | tr '\n' ' '; }
fact "cut -d' ' -f1 /proc/modules | sort | tr '\n' ' '"
st special-network-cards nvme-disk open "the machine has an NVMe disk"; fact "ls /sys/class/nvme; cut -d' ' -f1 /proc/modules | grep nvme"; as plain module nvme + module nvme_core + there '/dev/nvme0*'
st special-network-cards no-such-card shut "no card of Mellanox, Broadcom or Intel is in the machine"; fact "cut -d' ' -f1 /proc/modules | grep -cE '^(mlx5_core|bnxt_en|bnxt_re|ice|irdma|ena|gve)$'"; as plain module mlx5_core + module bnxt_en + module ice + ifname mlx5_core + ifname bnxt_en + there '/sys/class/infiniband/*'
st graphics-card vmware open "the machine has the screen card of VMware"; fact "cut -d' ' -f1 /proc/modules | grep vmwgfx; ls -l /dev/dri"; as plain module vmwgfx; as lab drm /dev/dri/card0 + open /dev/dri/renderD128
st graphics-card no-amd shut "no card of AMD, Intel or Nvidia"; as plain module amdgpu + module i915 + module xe + module nouveau
st host-of-virtual-machines no-processor shut "the processor has neither vmx nor svm"; fact "ls -l /dev/kvm; grep -owE 'vmx|svm' /proc/cpuinfo | sort -u; cut -d' ' -f1 /proc/modules | grep kvm"; as plain kvm; as root run modprobe kvm + run modprobe kvm_amd + run modprobe kvm_intel + there /dev/kvm
st selinux-on started open "started with security=selinux"; fact "cat /sys/kernel/security/lsm"; as plain there /sys/fs/selinux/enforce + read /proc/self/attr/current; as root run mount -t selinuxfs s /sys/fs/selinux + there /sys/fs/selinux/enforce + read /sys/fs/selinux/enforce
st persistent-memory there open "a part of the memory given to the kernel as persistent memory"; fact "ls /sys/bus/nd/devices /sys/bus/dax/devices; ls -l /dev/pmem*"; as root run mkfs.ext4 -q -F /dev/pmem0 + run mkdir -p /mnt/p + run mount -o dax /dev/pmem0 /mnt/p; fact "grep pmem /proc/mounts"; chmod 777 /mnt/p; as plain run touch /mnt/p/f
mods > $D/m0
st driver-of-a-device usb-before shut "nothing is plugged in"; as plain module cdc_ether + module rndis_host + module usbnet + module ftdi_sio
st driver-of-a-device usb-plug open "somebody plugs in a network card for USB"; hostdo "device_add usb-net,id=u1,bus=x.0" 12; fact "ls /sys/bus/usb/devices"; as plain module usbnet + module rndis_host + module cdc_ether; echo "F|loaded by the plug|$(mods | comm -13 $D/m0 - | tr '\n' ' ')"
st ssh-nothing none shut "end"
