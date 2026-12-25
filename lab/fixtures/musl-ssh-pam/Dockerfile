# musl-ssh-pam: the PAM and Kerberos builds of sshd on Alpine 3.21
# (CVE-2026-123158).
#
# STAND-IN. The publisher keeps no affected build of openssh-server-pam or
# openssh-server-krb5: the repository holds 9.9_p2-r1, the build with the fix,
# and the installation media hold neither package. The programs here are the
# r1 builds. Only the version in the package database is set back to
# 9.9_p2-r0, the last affected one. What is real: which programs are
# installed, which of them the packaged init script starts, and what each one
# says about its settings. What is not: that the running program has the flaw.
#
# Alpine 3.21 is used because its repository no longer changes, so the exact
# versions stay available, and because its init script finds "UsePAM yes" in
# one spelling only.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/musl-ssh-pam/Dockerfile lab/fixtures
FROM alpine:3.21.10@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

ARG OPENSSH_VERSION=9.9_p2-r1
ARG SHOWN_VERSION=9.9_p2-r0
ARG PACKAGES="openssh-server openssh-server-pam"

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    set -eu; if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi; \
    pinned=; for p in $PACKAGES; do pinned="$pinned $p=$OPENSSH_VERSION"; done; \
    apk add --no-cache openrc=0.55.1-r2 $pinned; \
    sed -i "s/^V:$OPENSSH_VERSION\$/V:$SHOWN_VERSION/" /lib/apk/db/installed

# labscan is the account without root. "*" lets it log in with a key.
RUN --network=none adduser -D labscan && adduser -D lab-marker \
 && sed -i 's/^labscan:[^:]*:/labscan:*:/' /etc/shadow \
 && printf 'lab-marker:%s\n' "$(head -c 24 /dev/urandom | base64)" | chpasswd -c sha512 2>/dev/null

COPY --chmod=0755 common/openrc-ssh-entrypoint.sh /usr/local/sbin/lab-entrypoint
COPY --chmod=0755 common/lab-running-sshd.sh /usr/local/bin/lab-running-sshd

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=usepam-yes
ARG LAB_START=service
RUN --network=none --mount=type=bind,source=musl-ssh-pam/states.sh,target=/run/lab/states.sh \
    set -eu; sh /run/lab/states.sh "$LAB_STATE"; \
    if [ "$LAB_START" = service ]; then rc-update add sshd default; fi

ENV LAB_START=$LAB_START
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
