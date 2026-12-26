# nginx-own-unit: the packaged nginx is harmless, and a unit of the
# administrator starts a second one that is not.
#
# Debian 11 with nginx-extras 1.18.0-6 from the time before the release, as on a
# machine that was installed early and never got the update of nginx: affected by
# CVE-2021-23017 (fixed in 1.18.0-6.1) and by CVE-2022-41741 (fixed in
# 1.18.0-6.1+deb11u3). nginx-extras is the package that is built with the mp4
# module. The default configuration has neither a resolver nor an mp4 directive.
# edge.service is enabled and starts nginx with /etc/nginx/edge.conf, which has
# both. A check that reads only the default file says "not exposed" offline.
#
# The packaged default site is switched off because it listens on [::]:80 and
# nginx refuses to start where the container has no IPv6. There is no systemd in
# the image: the entry point starts what the two units would start, and an
# offline scan cannot count the unit, so its right answer is "unknown".
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-own-unit/Dockerfile lab/fixtures
FROM debian:bullseye-20211011-slim@sha256:dddc0f5f01db7ca3599fd8cf9821ffc4d09ec9d7d15e49019e73228ac1eee7f9

ARG SNAPSHOT=20210515T000000Z
ARG NGINX_VERSION=1.18.0-6
# The program was built again for a new perl, the files were not.
ARG NGINX_BUILD=1.18.0-6+b1

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bullseye "$SNAPSHOT" \
        "nginx-extras=$NGINX_BUILD" \
        "nginx-common=$NGINX_VERSION" \
        perl-base=5.32.1-4 iproute2 procps \
 && rm /etc/nginx/sites-enabled/default

COPY --chmod=0644 nginx-own-unit/site.conf /etc/nginx/conf.d/site.conf
COPY --chmod=0644 nginx-own-unit/edge.conf /etc/nginx/edge.conf
COPY --chmod=0644 nginx-own-unit/edge.service /etc/systemd/system/edge.service
RUN mkdir -p /etc/systemd/system/multi-user.target.wants \
 && ln -s /etc/systemd/system/edge.service /etc/systemd/system/multi-user.target.wants/edge.service

EXPOSE 8080 8090
STOPSIGNAL SIGQUIT
CMD ["sh", "-c", "/usr/sbin/nginx -c /etc/nginx/edge.conf && exec /usr/sbin/nginx -g 'daemon off;'"]
