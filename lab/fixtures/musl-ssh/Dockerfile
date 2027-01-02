# musl-ssh: OpenSSH server without PAM on Alpine 3.23 (CVE-2026-123158).
#
# openssh 10.2_p1-r0 is the last Alpine 3.23 build before the fix
# (10.2_p1-r1). The online repository keeps only the newest build of a
# package, so both builds come from the installation media of the publisher,
# which stay available: 3.23.7 holds r0, 3.23.8 holds r1. The packages are
# checked against the signed index on the medium.
#
# One Dockerfile for many fixtures. The build arguments in fixtures.yaml say
# which medium, which packages and which state (states.sh).
#
# root has "*" as its password in the base image, and the account lab-marker
# gets a $6$ hash of a random password that nobody knows. With the packaged
# configuration that is every condition the vendor lists.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/musl-ssh/Dockerfile lab/fixtures
FROM alpine:3.19.1@sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b AS media
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache libarchive-tools=3.8.3-r0
ARG ISO=3.23.7
ARG ISO_SHA256=60eb3acbe6bfb2a754d0fbef0255b516cb51dedec47c9068b991bb5b9831d671
ADD --checksum=sha256:$ISO_SHA256 https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/x86_64/alpine-virt-$ISO-x86_64.iso /media/alpine.iso
RUN bsdtar -xf /media/alpine.iso -C /media apks

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

ARG OPENSSH_VERSION=10.2_p1-r0
ARG PACKAGES="openssh-server"

RUN --network=none \
    --mount=type=bind,from=media,source=/media/apks,target=/run/lab/apks \
    set -eu; pinned=; for p in $PACKAGES; do pinned="$pinned $p=$OPENSSH_VERSION"; done; \
    apk add --no-network --no-cache --repositories-file /dev/null --repository /run/lab/apks openrc $pinned

# labscan is the account without root. "*" lets it log in with a key.
RUN --network=none adduser -D labscan && adduser -D lab-marker \
 && sed -i 's/^labscan:[^:]*:/labscan:*:/' /etc/shadow \
 && printf 'lab-marker:%s\n' "$(head -c 24 /dev/urandom | base64)" | chpasswd -c sha512 2>/dev/null

COPY --chmod=0755 common/openrc-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=default
ARG LAB_START=service
RUN --network=none --mount=type=bind,source=musl-ssh/states.sh,target=/run/lab/states.sh \
    set -eu; sh /run/lab/states.sh "$LAB_STATE"; \
    case $LAB_START in service|stopped|public) test -e /etc/runlevels/boot/sshd || rc-update add sshd default;; esac

ENV LAB_START=$LAB_START
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
