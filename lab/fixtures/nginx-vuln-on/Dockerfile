# nginx-vuln-on: nginx 1.20.0 with a resolver directive (CVE-2021-23017).
#
# The official upstream image, pinned by digest, plus one configuration file.
# nginx 1.20.0 is the last stable release before the fix in 1.20.1.
# The image is Debian 10 with the nginx.org package "nginx 1.20.0-1~buster".
# That package is not Debian's own nginx package although it has the same
# name, so Debian tracker rows do not describe it (see lab/README.md).
# The image has no ss, ps or systemctl.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-vuln-on/Dockerfile lab/fixtures
FROM nginx:1.20.0@sha256:ea4560b87ff03479670d15df426f7d02e30cb6340dcd3004cdfc048d6a1d54b4

COPY --chmod=0644 nginx-vuln-on/lab-proxy.conf /etc/nginx/conf.d/lab-proxy.conf
