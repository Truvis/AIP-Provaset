#!/bin/sh
# Puts one state of CVE-2023-48795 on RHEL 8 into the image (build time only).
#
# usage: states.sh <state>
#
# The names are the ids of content/dossiers/CVE-2023-48795/states.yaml, or
# close to them. The strict lists are the ones Red Hat gives for RHEL 7.
set -eu
main=/etc/ssh/sshd_config
strict() {
    printf '%s\n' \
        'Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com' \
        'MACs umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512' |
        cat - "$main" > /tmp/new
    cat /tmp/new > "$main"
    rm /tmp/new
}

case $1 in
    default) ;;
    # The unit passes the lists of the policy on the command line, and those win.
    strict-file-policy-untouched)
        strict
        ;;
    # /etc/sysconfig/sshd is read after the policy, so the empty value counts.
    strict-file-policy-opt-out)
        strict
        test "$(grep -c '^CRYPTO_POLICY=' /etc/sysconfig/sshd)" = 0
        echo 'CRYPTO_POLICY=' >> /etc/sysconfig/sshd
        ;;
    # The subpolicy that Red Hat publishes for this CVE.
    subpolicy)
        printf '%s\n' 'cipher@SSH = -CHACHA20-POLY1305' 'ssh_etm = 0' \
            > /etc/crypto-policies/policies/modules/CVE-2023-48795.pmod
        update-crypto-policies --set DEFAULT:CVE-2023-48795
        ;;
    *)
        echo "unknown state: $1" >&2
        exit 2
        ;;
esac
