# Services of Debian 12 with Debian's own repairs, and what the programs of the
# projects need to run: Java and libcurl. The programs themselves are not in it. The
# recipe unpacks them next to it and mounts them (safe/recipes.yaml).
#
# Build context is lab/fixtures, as for every machine of the lab.
FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20261201T000000Z

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        default-jre-headless libcurl4 tomcat10 activemq apache2 dropbear-bin iproute2 procps \
 && rm -rf /usr/share/doc /usr/share/man /usr/share/locale
