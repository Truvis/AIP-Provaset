# The bench: the emulator, tools for disks, and the program that gives a folder to a guest. Nothing in it is a target.
FROM debian:13
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-system-x86 seabios qemu-utils e2fsprogs socat virtiofsd >/dev/null \
 && rm -rf /var/lib/apt/lists/* && qemu-system-x86_64 --version | head -1
