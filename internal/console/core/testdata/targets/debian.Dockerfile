# Debian with an ssh server as the package configures it (PAM is on).
FROM debian:12-slim
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then \
        sed -i 's|http://|https://|' /etc/apt/sources.list.d/debian.sources; \
        echo 'Acquire::https::CAInfo "/run/lab/ca.crt";' > /etc/apt/apt.conf.d/99lab; \
    fi \
 && apt-get update && apt-get install -y --no-install-recommends openssh-server sudo acl \
 && rm -f /etc/apt/apt.conf.d/99lab \
 && useradd --create-home --shell /bin/bash --groups sudo admin \
 && echo 'admin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/admin \
 && mkdir -p /run/sshd
CMD ["/usr/sbin/sshd", "-D", "-e"]
