# Rocky Linux with an ssh server as the package configures it (PAM is on, and
# only root may read sshd_config).
FROM rockylinux:9.3-minimal
RUN --mount=type=secret,id=lab_ca,target=/run/lab/ca.crt,mode=0444 \
    if [ -s /run/lab/ca.crt ]; then echo 'sslcacert=/run/lab/ca.crt' >> /etc/dnf/dnf.conf; fi \
 && microdnf install -y openssh-server openssh-clients sudo acl shadow-utils findutils policycoreutils \
 && sed -i '/^sslcacert=/d' /etc/dnf/dnf.conf \
 && useradd --create-home --shell /bin/bash --groups wheel admin \
 && echo 'admin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/admin \
 && ssh-keygen -A
CMD ["/usr/sbin/sshd", "-D", "-e"]
