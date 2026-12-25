# nginx-vuln-off: nginx 1.20.0 with no resolver directive (CVE-2021-23017).
#
# Same image as nginx-vuln-on. The added server block proxies to a literal
# address and has no resolver directive, so the vulnerable resolver code is
# not used. The file contains a commented-out resolver line as a trap for
# collectors that search the text instead of parsing it.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-vuln-off/Dockerfile lab/fixtures
FROM nginx:1.20.0@sha256:ea4560b87ff03479670d15df426f7d02e30cb6340dcd3004cdfc048d6a1d54b4

COPY --chmod=0644 nginx-vuln-off/lab-proxy.conf /etc/nginx/conf.d/lab-proxy.conf
