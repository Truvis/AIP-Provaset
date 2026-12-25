# kernel: Debian 12 with an installed kernel that does not run.
#
# A container runs on the kernel of its host. What can be shown here is the
# part on disk: the signed kernel image is matched to the rows of its source
# "linux", and the state of two modules is read from /lib/modules and
# /etc/modprobe.d.
#
# linux-image-6.1.0-21-cloud-amd64 is version 6.1.90-1. Its source package is
# linux-signed-amd64 with version 6.1.90+1, which no feed names. The cloud
# flavour is a third of the size of the normal one.
#
#   tipc  "install tipc /bin/false": modprobe does not load it
#   dccp  "blacklist dccp": still loaded when a program asks for it by name
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/kernel/Dockerfile lab/fixtures
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240620T000000Z

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" linux-image-6.1.0-21-cloud-amd64=6.1.90-1 \
 && rm -f /boot/initrd.img-* \
 && printf 'install tipc /bin/false\nblacklist dccp\n' > /etc/modprobe.d/lab.conf

CMD ["sleep", "infinity"]
