# The bench: emulator, disk tools, unpackers. Nothing in it is a target.
FROM debian:13
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
  qemu-system-x86 seabios qemu-utils e2fsprogs kmod cpio rpm2cpio xz-utils zstd python3 socat binutils ca-certificates >/dev/null 2>&1 \
  && rm -rf /var/lib/apt/lists/* && qemu-system-x86_64 --version | head -1
