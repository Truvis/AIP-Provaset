# musl-ssh-324: Alpine 3.23 with the openssh of Alpine 3.24 (CVE-2026-123158).
#
# Found by the breaker. openssh 10.3_p1 of Alpine 3.24 before its fix
# (10.3_p1-r2) comes from the installation medium 3.24.3 of the publisher. On a
# machine that takes single packages from a newer branch, os-release still says
# 3.23, and the version sorts above the fix of that branch, 10.2_p1-r1.
#
# root has "*" as its password in the base image, and the account lab-marker
# gets a $6$ hash of a random password that nobody knows, as in musl-ssh.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/musl-ssh-324/Dockerfile lab/fixtures
FROM alpine:3.19.1@sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b AS media
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache libarchive-tools=3.8.3-r0
ADD --checksum=sha256:cdc1bc0efc64d8d611bf3733f54868172a545888dfd726f518bf279bcb0ff1af \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.3-x86_64.iso /media/alpine.iso
RUN bsdtar -xf /media/alpine.iso -C /media apks

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN --network=none \
    --mount=type=bind,from=media,source=/media/apks,target=/run/lab/apks \
    apk add --no-network --no-cache --repositories-file /dev/null --repository /run/lab/apks openrc openssh-server

RUN --network=none adduser -D labscan && adduser -D lab-marker \
 && sed -i 's/^labscan:[^:]*:/labscan:*:/' /etc/shadow \
 && printf 'lab-marker:%s\n' "$(head -c 24 /dev/urandom | base64)" | chpasswd -c sha512 2>/dev/null \
 && rc-update add sshd default

COPY --chmod=0755 common/openrc-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd
ENV LAB_START=service
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
