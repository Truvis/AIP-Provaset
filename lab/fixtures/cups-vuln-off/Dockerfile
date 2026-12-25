# cups-vuln-off: the cups-vuln fixture with the vulnerable feature turned off.
#
# Same package as cups-vuln (cups-filters 1.28.17-3, affected by
# CVE-2024-47176). The only difference is the configuration line
# "BrowseRemoteProtocols none", so cups-browsed does not accept legacy CUPS
# browsing packets and does not bind UDP 631. The unit stays enabled.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/cups-vuln-off/Dockerfile lab/fixtures
FROM debian:bookworm-20240904-slim@sha256:a629e796d77a7b2ff82186ed15d01a493801c020eed5ce6adaa2704356f15a1c

ARG SNAPSHOT=20240920T000000Z
ARG CUPS_FILTERS_VERSION=1.28.17-3

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common/apt-snapshot.sh,target=/run/lab/apt-snapshot.sh \
    sh /run/lab/apt-snapshot.sh bookworm "$SNAPSHOT" \
        "cups-browsed=$CUPS_FILTERS_VERSION" \
        cups-daemon iproute2 procps

COPY --chmod=0755 common/cups-entrypoint.sh /usr/local/sbin/lab-entrypoint

# The toggle. The build fails if the packaged file does not have exactly one
# active BrowseRemoteProtocols line to replace.
RUN test "$(grep -c '^BrowseRemoteProtocols ' /etc/cups/cups-browsed.conf)" = 1 \
 && sed -i 's/^BrowseRemoteProtocols .*/BrowseRemoteProtocols none/' /etc/cups/cups-browsed.conf \
 && grep -x 'BrowseRemoteProtocols none' /etc/cups/cups-browsed.conf

ENTRYPOINT ["/usr/local/sbin/lab-entrypoint"]
