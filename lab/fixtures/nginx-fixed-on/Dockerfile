# nginx-fixed-on: nginx 1.20.1 with a resolver directive (CVE-2021-23017).
#
# The official upstream image of the first fixed stable release, pinned by
# digest, with the same configuration file as nginx-vuln-on. The feature is
# on and the version is fixed.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-fixed-on/Dockerfile lab/fixtures
FROM nginx:1.20.1@sha256:a98c2360dcfe44e9987ed09d59421bb654cb6c4abe50a92ec9c912f252461483

COPY --chmod=0644 nginx-fixed-on/lab-proxy.conf /etc/nginx/conf.d/lab-proxy.conf
