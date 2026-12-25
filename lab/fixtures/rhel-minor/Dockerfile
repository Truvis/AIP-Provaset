# rhel-minor: Red Hat Enterprise Linux 8.6, a minor release with extended
# support.
#
# The fix for a CVE has another version in 8.6 than in the last minor release,
# and it sorts below that one. glibc 2.28-189.5.el8_6 is below both fixes of
# CVE-2023-4911, and the report has to name the one of 8.6.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/rhel-minor/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi8/ubi-minimal@sha256:33931dce809712888d1a8061bfa676963f517daca993984afed3251bc1fb5987

CMD ["sleep", "infinity"]
