# nginx-systemd: Debian's nginx 1.22.1 under systemd, with a drop-in that gives
# the unit a file system view of its own. Counterexamples of the break step.
#
# The process list shows the path that nginx was started with. The same path is
# another file, or none, for everybody else on the machine.
#
# It needs a privileged container:
#   docker run -d --privileged --tmpfs /run --tmpfs /run/lock <image>
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-systemd/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20260601T000000Z
ARG NGINX_VERSION=1.22.1-9+deb12u6

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "nginx=$NGINX_VERSION" "nginx-common=$NGINX_VERSION" \
        systemd systemd-sysv dbus iproute2 procps

ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

ARG LAB_PLACE=private-tmp
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
