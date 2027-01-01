# needrestart-jammy: needrestart on Ubuntu 22.04, both sides of the fix of
# CVE-2024-48990.
#
#   3.5-5ubuntu2.1    the last affected build
#   3.5-5ubuntu2.2    the fix (USN-7117-1)
#
# Packages come from snapshot.ubuntu.com, Ubuntu's archive by date.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/needrestart-jammy/Dockerfile lab/fixtures
FROM ubuntu:jammy-20240911.1@sha256:0e5e4a57c2499249aafc3b40fcd541e9a456aab7296681a3994d631587203f97

ARG SNAPSHOT=20241115T000000Z
ARG NEEDRESTART_VERSION=3.5-5ubuntu2.1

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-archive.sh,target=/run/lab/apt-archive.sh \
    LAB_TRIM=1 sh /run/lab/apt-archive.sh \
        "snapshot.ubuntu.com/ubuntu/$SNAPSHOT jammy main universe" \
        "snapshot.ubuntu.com/ubuntu/$SNAPSHOT jammy-updates main universe" \
        "snapshot.ubuntu.com/ubuntu/$SNAPSHOT jammy-security main universe" \
        -- "needrestart=$NEEDRESTART_VERSION"

COPY --chmod=0755 needrestart/interpscan.pl /usr/local/bin/lab-interpscan

CMD ["sleep", "infinity"]
