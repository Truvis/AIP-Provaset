# samba-el9: Samba on RHEL 9, for CVE-2025-10230.
#
#   own        4.21.3-7.el9_6. Red Hat builds no Active Directory domain
#              controller and calls its packages not affected
#   tranquil   4.21.8-1.el9 of Tranquil IT, with the packages samba-dc and
#              samba-dc-libs. This build has the domain controller and the
#              flaw, and its source package is called samba as well
#
# The base is Red Hat's own image, so /etc/os-release says rhel 9.6. Its
# repositories have no samba server. The own build is the Rocky Linux 9.6
# rebuild with the same version and release.
#
# Build context is lab/fixtures:
#   docker build -f lab/fixtures/samba-el9/Dockerfile lab/fixtures
FROM registry.access.redhat.com/ubi9/ubi-minimal:9.6@sha256:34880b64c07f28f64d95737f82f891516de9a3b43583f39970f7bf8e4cfa48b7

ARG BUILD=own

RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    --mount=type=bind,source=common,target=/run/lab/common \
    set -eu; rocky="Rocky-9 dl.rockylinux.org/vault/rocky/9.6"; \
    set -- "$rocky/BaseOS/x86_64/os" "$rocky/AppStream/x86_64/os"; \
    case "$BUILD" in \
        own) v=4.21.3-7.el9_6; names="samba samba-common-tools" ;; \
        tranquil) v=4.21.8-1.el9; names="samba samba-dc samba-dc-libs samba-common-tools samba-tools python3-samba-dc"; \
            set -- "$@" "$rocky/devel/x86_64/os" "TISSAMBA-9 samba.tranquil.it/redhat9/samba-4.21.8" ;; \
    esac; \
    pinned=; for p in $names; do pinned="$pinned $p-$v"; done; \
    LAB_TRIM=1 sh /run/lab/common/rpm-archive.sh "$@" -- $pinned

COPY --chmod=0755 common/samba-effective.sh /usr/local/bin/lab-samba-effective

ARG LAB_STATE=rhel9-own
RUN --network=none --mount=type=bind,source=common/samba-state.sh,target=/run/lab/samba-state.sh \
    sh /run/lab/samba-state.sh "$LAB_STATE"

CMD ["sleep", "infinity"]
