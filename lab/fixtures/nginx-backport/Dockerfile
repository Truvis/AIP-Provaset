# nginx-backport: Debian 11 nginx 1.18.0-6.1 with a resolver directive.
#
# Debian fixed CVE-2021-23017 in nginx 1.18.0-6.1 by backporting the patch
# (Debian bug 989095). The binary still reports "nginx/1.18.0", which lies
# inside the upstream affected range (0.6.18 up to 1.20.0). The resolver
# directive is present, so a check that trusts the upstream version or the
# banner reports this host as exposed. The correct verdict is not_affected.
# The installed binary package is nginx-light; its source package is nginx.
# The packaged default site is switched off because it listens on [::]:80 and
# nginx refuses to start where the container has no IPv6. The lab server block
# on port 8080 is the only one left.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-backport/Dockerfile lab/fixtures
FROM debian:bullseye-20211011-slim@sha256:dddc0f5f01db7ca3599fd8cf9821ffc4d09ec9d7d15e49019e73228ac1eee7f9

ARG SNAPSHOT=20211015T000000Z
ARG NGINX_VERSION=1.18.0-6.1

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bullseye "$SNAPSHOT" \
        "nginx-light=$NGINX_VERSION" \
        "nginx-common=$NGINX_VERSION" \
        iproute2 procps \
 && rm /etc/nginx/sites-enabled/default

COPY --chmod=0644 nginx-backport/lab-proxy.conf /etc/nginx/conf.d/lab-proxy.conf

EXPOSE 8080
STOPSIGNAL SIGQUIT
CMD ["nginx", "-g", "daemon off;"]
