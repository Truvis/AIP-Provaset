# webmin-deb: Webmin 1.883 from the project's Debian package on Debian 12
# (CVE-2019-15107).
#
# 1.883 is the only affected version in the package pool of the project for
# Debian. The vendor's text names 1.890 as the version that is vulnerable in
# any set-up. The script of 1.883 has no check of passwd_mode either, so it is
# in the same position. See webmin/Dockerfile: Webmin is never started.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/webmin-deb/Dockerfile lab/fixtures
FROM scratch AS package
ADD --checksum=sha256:7f1cd7ec1cee3694a800892f34823fa504e8c46ee0e0d17148a37ce51beb9b3d \
    https://download.webmin.com/download/repository/pool/contrib/w/webmin/webmin_1.883_all.deb /webmin.deb

FROM debian:bookworm-20240612-slim@sha256:67f3931ad8cb1967beec602d8c0506af1e37e8d73c2a0b38b181ec5d8560d395

ARG SNAPSHOT=20240620T000000Z

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    set -eu; sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" perl=5.36.0-7+deb12u1; \
    useradd --create-home --shell /bin/sh labscan

COPY --chmod=0755 webmin/lab-passwd-mode.sh /usr/local/bin/lab-passwd-mode

RUN --network=none \
    --mount=type=bind,from=package,source=/webmin.deb,target=/run/lab/webmin.deb \
    --mount=type=bind,source=webmin/install.sh,target=/run/lab/install.sh \
    sh /run/lab/install.sh /run/lab/webmin.deb

ARG LAB_STATE=default
RUN --network=none --mount=type=bind,source=webmin/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
