# nginx-trusty: Ubuntu 14.04 with nginx 1.4.6. Counterexample of the break
# step.
#
# This version takes a second http block, which -g "include ...;" can bring.
# nginx 1.9.3 and later refuse it. The packages come from Launchpad.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-trusty/Dockerfile lab/fixtures
FROM ubuntu:14.04@sha256:64483f3496c1373bfd55348e88694d1c4d0c9b660dee6bfef5e12f43b9933b30

ADD --checksum=sha256:b0cf66bff817d2275779b1038b4d12a1119dc773f60d9e030feb06c42be03fc4 \
    https://launchpad.net/ubuntu/+archive/primary/+files/libssl1.0.0_1.0.1f-1ubuntu2.27_amd64.deb /usr/local/lib/lab/debs/
ADD --checksum=sha256:5b0876c6daaaf4b38b79ac868da4da5292ae1cacb31f240e21576e4daaa4c2ea \
    https://launchpad.net/ubuntu/+archive/primary/+files/nginx-common_1.4.6-1ubuntu3.9_all.deb /usr/local/lib/lab/debs/
ADD --checksum=sha256:16581e77b90b47c2e89018a525964252a4aaac0950c2f4752952f93744f4d994 \
    https://launchpad.net/ubuntu/+archive/primary/+files/nginx-light_1.4.6-1ubuntu3.9_amd64.deb /usr/local/lib/lab/debs/
RUN --network=none DEBIAN_FRONTEND=noninteractive dpkg -i /usr/local/lib/lab/debs/*.deb \
 && rm -r /usr/local/lib/lab/debs && nginx -v

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=g-second-http
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
