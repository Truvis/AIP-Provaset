# coredump-el8: systemd 239 on RHEL 8, affected by CVE-2025-4598 without a fix.
#
# This is Red Hat's own base image and nothing else. The helper
# systemd-coredump is in the package systemd. Red Hat defers the fix, so the
# row has no fixed version and every build counts as affected.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/coredump-el8/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/ubi:8.10@sha256:4d3ec8c2caa9f3ae0fb31926c6d8791158ffb2ff80adb953ab558d6e1405bf0d

COPY --chmod=0755 common/coredump-next-boot.sh /usr/local/bin/lab-next-boot

CMD ["sleep", "infinity"]
