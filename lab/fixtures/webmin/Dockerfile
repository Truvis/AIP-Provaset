# webmin: Webmin from the project's rpm packages on RHEL 7.6 (CVE-2019-15107).
#
# RHEL 7 is a system of the time: the install scripts of these versions know
# "Red Hat Enterprise Linux Server release 7" and refuse RHEL 8 and later. The
# base is Red Hat's own UBI image.
#
# The published packages 1.882 to 1.921 hold an altered password_change.cgi.
# WEBMIN IS NEVER STARTED, neither in the build nor in the container, and no
# state needs it. The state is proven by the package database, the hash of the
# script and the setting as Webmin's own reader returns it.
#
# One Dockerfile for many fixtures. The build arguments in fixtures.yaml say
# which version and which state (states.sh).
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/webmin/Dockerfile lab/fixtures
FROM scratch AS package
ARG WEBMIN_VERSION=1.920
ARG WEBMIN_SHA256=82803ddb1ed3389057d719e989ec77b73f023eadaa6d55540d34dcbe64bfa910
ADD --checksum=sha256:$WEBMIN_SHA256 https://download.webmin.com/download/yum/webmin-$WEBMIN_VERSION-1.noarch.rpm /webmin.rpm

FROM registry.access.redhat.com/ubi7/ubi-minimal:7.6@sha256:9b89fd4aa15ef07c4728d15d7a25fb5f1d7a6e8226a23d59d850950e31d4f22d

# The UBI repository has no perl, which Webmin is written in. It comes from the
# frozen vault of CentOS 7.6, the rebuild of the same release. No check looks
# at it.
ADD --checksum=sha256:8b48b04b336bd725b9e611c441c65456a4168083c4febc28e88828d8ec14827f --chmod=0644 \
    https://vault.centos.org/7.6.1810/os/x86_64/RPM-GPG-KEY-CentOS-7 /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/centos7-vault.sh,target=/run/lab/centos7-vault.sh \
    sh /run/lab/centos7-vault.sh /etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7 perl-5.16.3-293.el7

# The image has no useradd.
RUN --network=none echo 'labscan:x:1000:1000::/home/labscan:/bin/sh' >> /etc/passwd \
 && echo 'labscan:x:1000:' >> /etc/group && install -d -o 1000 -g 1000 /home/labscan

COPY --chmod=0755 webmin/lab-passwd-mode.sh /usr/local/bin/lab-passwd-mode

RUN --network=none \
    --mount=type=bind,from=package,source=/webmin.rpm,target=/run/lab/webmin.rpm \
    --mount=type=bind,source=webmin/install.sh,target=/run/lab/install.sh \
    sh /run/lab/install.sh /run/lab/webmin.rpm

# Declared here and not above, so that all states share the layers before.
ARG LAB_STATE=default
RUN --network=none --mount=type=bind,source=webmin/states.sh,target=/run/lab/states.sh \
    sh /run/lab/states.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
