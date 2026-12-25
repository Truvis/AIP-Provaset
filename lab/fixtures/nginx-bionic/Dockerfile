# nginx-bionic: Ubuntu 18.04 with nginx 1.14.0-0ubuntu2, the build of Ubuntu
# 18.10. Counterexample of the break step.
#
# Ubuntu 18.10 went out of support in July 2019 with this build, so it has no
# fix for CVE-2026-42945 and CVE-2026-9256. Its version is above Ubuntu's fix
# for 18.04 (1.14.0-0ubuntu1.11+esm2). A machine has it when somebody took one
# package from the later release. The packages come from Launchpad.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/nginx-bionic/Dockerfile lab/fixtures
FROM ubuntu:bionic-20180426@sha256:c8c275751219dadad8fa56b3ac41ca6cb22219ff117ca98fe82b42f24e1ba64e

ADD --checksum=sha256:b7e9005b4ee755c7d07cc79af387ffc6e946abecba54360973532fc87b659dd5 \
    https://launchpad.net/ubuntu/+archive/primary/+files/nginx-light_1.14.0-0ubuntu2_amd64.deb /usr/local/lib/lab/debs/
ADD --checksum=sha256:890ab33237802fe73cb49ade3fccf78c0b1596c20245ab2b7642f9571234f84c \
    https://launchpad.net/ubuntu/+archive/primary/+files/nginx-common_1.14.0-0ubuntu2_all.deb /usr/local/lib/lab/debs/
ADD --checksum=sha256:96e64a55c81cdde881a4c9f537d123d5130cb922d687af3e9476aeb33fdf993d \
    https://launchpad.net/ubuntu/+archive/primary/+files/libnginx-mod-http-echo_1.14.0-0ubuntu2_amd64.deb /usr/local/lib/lab/debs/
ADD --checksum=sha256:82e424d50e144320319414a1964d3a980abde4bc39fc7d8c2885819328cb5cb4 \
    https://launchpad.net/ubuntu/+archive/primary/+files/libssl1.1_1.1.0g-2ubuntu4_amd64.deb /usr/local/lib/lab/debs/
RUN --network=none DEBIAN_FRONTEND=noninteractive dpkg -i /usr/local/lib/lab/debs/*.deb \
 && rm -r /usr/local/lib/lab/debs && nginx -v

COPY --chmod=0755 common/web-entrypoint.sh /usr/local/sbin/lab-entrypoint
ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]

ARG LAB_PLACE=rules
ARG LAB_RULES=both.conf
RUN --network=none \
    --mount=type=bind,source=nginx-rules,target=/run/lab/rules \
    --mount=type=bind,source=common/nginx-state.sh,target=/run/lab/nginx-state.sh \
    sh /run/lab/nginx-state.sh "$LAB_PLACE" "/run/lab/rules/$LAB_RULES"
