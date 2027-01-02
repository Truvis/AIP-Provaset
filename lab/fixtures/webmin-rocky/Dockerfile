# webmin-rocky: Webmin 1.890 on Rocky Linux 9.3 (CVE-2019-15107), a system
# that no row names.
#
# The vendor's package runs on many systems, and rows are written for one
# distribution and release each. This one is there to show that a platform
# without a row is "unknown" and never clean. Only the package database entry
# and the files are needed: the installation script refuses this system, so it
# is not run and there is no /etc/webmin. See webmin/Dockerfile.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/webmin-rocky/Dockerfile lab/fixtures
FROM scratch AS package
ADD --checksum=sha256:6591b31485623f77362d315c31a3df3e5a946b417689f33f4d1360cd63914d0f \
    https://download.webmin.com/download/yum/webmin-1.890-1.noarch.rpm /webmin.rpm

FROM rockylinux:9.3-minimal@sha256:305de618a5681ff75b1d608fd22b10f362867dff2f550a4f1d427d21cd7f42b4

RUN --network=none --mount=type=bind,from=package,source=/webmin.rpm,target=/run/lab/webmin.rpm \
    rpm -i --nodeps --noscripts /run/lab/webmin.rpm && rm -rf /usr/libexec/webmin/*/

CMD ["sleep", "infinity"]
