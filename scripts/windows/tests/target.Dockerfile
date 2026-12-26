# Plays Windows for the tests of a machine that is scanned over SSH: PowerShell 7 and the SSH server of OpenSSH.
# The proxy and the certificate are only for machines that reach the package list of Alpine through one.
FROM mcr.microsoft.com/powershell:7.4-alpine-3.20
RUN --mount=type=secret,id=build_ca,mode=0444 \
    if [ -s /run/secrets/build_ca ]; then cat /run/secrets/build_ca >>/etc/ssl/certs/ca-certificates.crt; fi; \
    apk add --no-cache openssh-server openssh-client-default openssh-keygen openssh-sftp-server
