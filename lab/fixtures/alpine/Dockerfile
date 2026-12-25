# alpine: Alpine 3.19.1 with a handful of packages, for apk collector coverage.
#
# The base image is pinned by digest. Added packages are pinned by exact
# version from the v3.19 repositories. Alpine keeps only the newest build of a
# package per branch, so these pins hold because v3.19 is past its end of
# life and no longer changes. nginx 1.24.0 is newer than the CVE-2021-23017
# fix (1.20.1). Its packaged configuration has no resolver directive. nginx
# is installed and not started: the packaged default site listens on [::]:80,
# which fails where the container has no IPv6, and the fixture keeps the
# packaged files untouched. openssh and cups-browsed are not installed.
# There is no ss and no systemctl in this image.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/alpine/Dockerfile lab/fixtures
FROM alpine:3.19.1@sha256:c5b1261d6d3e43071626931fc004f70149baeba2c8ec672bd4f27761f8e1ad6b

ARG NGINX_VERSION=1.24.0-r16

# apk reads HTTPS_PROXY from the environment. A CA bundle mounted as the
# BuildKit secret "lab_ca" is trusted for the build only.
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then export SSL_CERT_FILE=/run/lab/ca.crt; fi \
 && apk add --no-cache "nginx=$NGINX_VERSION"

CMD ["sleep", "infinity"]
