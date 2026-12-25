# nginx-vuln-second-conf: a second nginx with a file of its own.
#
# Same image and same default configuration as nginx-vuln-off (nginx 1.20.0,
# affected by CVE-2021-23017, no resolver directive). An administrator started
# the same program a second time with an empty -g and with -c and another file,
# and that file has a resolver directive. This is the counterexample of batch 1:
# a check that reads only the default file says "not exposed".
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-vuln-second-conf/Dockerfile lab/fixtures
FROM nginx:1.20.0@sha256:ea4560b87ff03479670d15df426f7d02e30cb6340dcd3004cdfc048d6a1d54b4

COPY --chmod=0644 nginx-vuln-off/lab-proxy.conf /etc/nginx/conf.d/lab-proxy.conf
COPY --chmod=0644 nginx-vuln-second-conf/edge.conf /etc/nginx/edge.conf

CMD ["sh", "-c", "nginx -g '' -c /etc/nginx/edge.conf && exec nginx -g 'daemon off;'"]
