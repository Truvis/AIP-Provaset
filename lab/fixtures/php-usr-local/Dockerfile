# php-usr-local: PHP-FPM 7.3.10 built from source into /usr/local on Debian 10
# (CVE-2019-11043). The official image of the PHP project's container team,
# unchanged but for the entry point. PHP 7.3 below 7.3.11 is affected, no
# package knows this build, and the scanner has no product fact for PHP.
#
# FPM listens on TCP 9000. The web server in front would be elsewhere.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/php-usr-local/Dockerfile lab/fixtures
FROM php:7.3.10-fpm@sha256:3405ecb4e90b887a246650f0cffe3d2d54359d6f89af094d85fab97e3375d64a

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
RUN --network=none mkdir -p /usr/local/lib/lab \
 && echo '/usr/local/sbin/php-fpm --daemonize' > /usr/local/lib/lab/start
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
CMD []
