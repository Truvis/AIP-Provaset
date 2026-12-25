# shellcheck shell=sh disable=SC2034 # the scripts use the names set here
# The test targets of start-test-targets.sh and stop-test-targets.sh. The
# scripts read this file after common.sh. It does nothing by itself.

TARGETS_NET=${PROVASET_TARGETS_NET:-172.30.77}
TARGETS_PREFIX=provaset-target
TARGETS_NETWORK=provaset-test-targets
TARGETS_LABEL=provaset.role=test-target
TARGETS_IMAGE=provaset-target

case $TARGETS_NET in
    *[!0-9.]* | *.*.*.* | *..* | .* | *.) fail "PROVASET_TARGETS_NET must be the first three numbers of a network, for example 172.30.77" ;;
    *.*.*) ;;
    *) fail "PROVASET_TARGETS_NET must be the first three numbers of a network, for example 172.30.77" ;;
esac

# name|last number of the address|ssh or the port of the web server|what a scan has to say
target_table() {
    cat <<'TABLE'
ssh-vuln|11|ssh|CVE-2024-6387 exposed: old SSH server, normal settings
ssh-fixed|12|ssh|CVE-2024-6387 not reported: repaired by the distribution
ssh-vuln-lgt0|13|ssh|CVE-2024-6387 affected, not exposed: old, with a protecting setting
nginx-vuln-on|21|80|CVE-2021-23017 potential: old web server
nginx-fixed-on|22|80|nothing: repaired web server
nginx-backport|23|8080|CVE-2021-23017 potential, a false alarm: repaired, shows the old number
TABLE
}
target_names() { target_table | cut -d'|' -f1; }
target_line() { target_table | awk -F'|' -v name="$1" '$1 == name'; }
target_address() { printf '%s.%s' "$TARGETS_NET" "$(target_line "$1" | cut -d'|' -f2)"; }

# list_targets [name...]: how to scan each target and what has to come out.
list_targets() {
    say "What a scan has to say:"
    target_table | while IFS='|' read -r name number kind expected; do
        case " ${*:-$name} " in *" $name "*) ;; *) continue ;; esac
        case $kind in
            ssh) command="scripts/scan-ssh.sh $TARGETS_NET.$number" ;;
            80) command="scripts/scan-web.sh http://$TARGETS_NET.$number" ;;
            *) command="scripts/scan-web.sh http://$TARGETS_NET.$number:$kind" ;;
        esac
        printf '\n  %-15s %s\n  %-15s %s\n' "$name" "$command" "" "$expected"
    done
}
