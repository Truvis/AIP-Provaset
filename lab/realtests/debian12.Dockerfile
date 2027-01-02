# The machine that carries the servers of the proofs: Debian 12 with an account for the scan.
FROM debian:12
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d \
 && apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server iproute2 procps ca-certificates >/dev/null 2>&1 \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man && mkdir -p /run/sshd && useradd -m -s /bin/bash scan
