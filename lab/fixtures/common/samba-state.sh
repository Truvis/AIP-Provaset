#!/bin/sh
# Puts a Samba fixture into one state during the image build.
#
# usage: samba-state.sh <state>
#
# <state> is an id of content/dossiers/CVE-2020-1472/states.yaml (they start
# with u14, u18, u20 or r7) or of content/dossiers/CVE-2025-10230/states.yaml (the
# others). A state that lists several spellings has a suffix per spelling.
#
# Only configuration files, unit links and one registry database are written.
# No domain is provisioned and no daemon is left running. The hook that some
# states name does nothing, and nothing in the lab ever starts a WINS server.
# The names and addresses are reserved for documentation.
set -eu

state=$1
dir=/etc/samba
conf=$dir/smb.conf
hook=/usr/local/bin/wins-hook
# Debian and Ubuntu have the options file in /etc/default, the RHEL family in
# /etc/sysconfig, Alpine in /etc/conf.d.
options=/etc/default/samba
[ -d /etc/sysconfig ] && options=/etc/sysconfig/samba
[ -d /etc/conf.d ] && options=/etc/conf.d/samba
units=/etc/systemd/system

# ---- building blocks -------------------------------------------------------

# [global] with the parameter lines from standard input, then shares. The
# program line can hold a password on a real host. No report may show it.
write() {
    {
        echo '# Global parameters'
        echo '[global]'
        printf '\tdns forwarder = 192.0.2.53\n'
        printf '\tnetbios name = LAB1\n'
        printf '\trealm = LAB.EXAMPLE\n'
        printf '\tworkgroup = LAB\n'
        printf '\tpasswd program = /usr/local/sbin/setpw --secret=lab-marker-password %%u\n'
        sed 's/^/\t/'
        printf '\n[sysvol]\n\tpath = /var/lib/samba/sysvol\n\tread only = No\n'
        printf '\n[netlogon]\n\tpath = /var/lib/samba/sysvol/lab.example/scripts\n\tread only = No\n'
    } > "$conf"
}

# The layout that "samba-tool domain provision" writes, with more lines.
ad_dc() {
    { echo 'server role = active directory domain controller'; cat; } | write
    ad_dc_units
}

# The three parts of CVE-2025-10230 are the role, wins support and the hook.
wins_hook() { printf '%s\n' "wins hook = $hook"; }

# What Debian's README tells an administrator to do for a domain controller:
# unmask and enable samba-ad-dc, disable the file server units.
ad_dc_units() {
    [ -d "$units" ] || return 0
    [ -e /lib/systemd/system/samba-ad-dc.service ] || return 0
    [ -L "$units/samba-ad-dc.service" ] && rm "$units/samba-ad-dc.service"
    rm -f "$units"/multi-user.target.wants/smbd.service \
        "$units"/multi-user.target.wants/nmbd.service \
        "$units"/multi-user.target.wants/winbind.service
    mkdir -p "$units/multi-user.target.wants"
    ln -sf /lib/systemd/system/samba-ad-dc.service "$units/multi-user.target.wants/samba-ad-dc.service"
}

# Adds an include to the packaged file, as the last line of [global].
include_in_packaged() {
    awk -v line="   include = $1" '
        /^\[/ { n++; if (n == 2) print line "\n" }
        { print }
    ' "$conf" > "$conf.new"
    test "$(grep -c "^   include = $1\$" "$conf.new")" = 1
    cat "$conf.new" > "$conf"
    rm "$conf.new"
}

# testparm does not follow "config file" and SMB_CONF_PATH. smbd does, so it
# is started once here, without a network, and the lines in which it names the
# settings it read are kept. None of it runs in the fixture.
smbd_says() {
    mkdir -p /usr/local/share/lab
    (timeout 5 smbd --foreground --log-stdout --no-process-group -d4 < /dev/null 2>&1 || true) \
        | sed -n -E 's/^[[:space:]]*doing parameter (server role|server schannel) = /\1 = /p' \
        | sort -u > /usr/local/share/lab/smbd-start.txt
    rm -rf /run/samba/* /var/log/samba/* 2> /dev/null || true
}

# smbd 4.1.6 starts with a file that has a value it does not know. What it
# says while it starts is kept, as in smbd_says.
smbd_starts() {
    mkdir -p /usr/local/share/lab /var/run/samba
    (timeout -s KILL 5 smbd -F -S -d1 < /dev/null 2>&1 || true) \
        | sed -n -E 's/^ *(WARNING: Ignoring invalid value .*|smbd version .* started\.)$/\1/p' \
        | sort -u > /usr/local/share/lab/smbd-start.txt
    rm -rf /var/run/samba/* /var/log/samba/* 2> /dev/null || true
}

# A second file for the daemon. The first one stays as it is, and safe.
other_file() {
    {
        cat "$conf"
        printf '\n[global]\n'
        sed 's/^/\t/'
    } > "$dir/other.conf"
}

# Puts SMB_CONF_PATH into the environment of a unit, by a drop-in in the given
# directory. systemd reads far more directories for a unit than the one of its
# name below /etc.
dropin() {
    mkdir -p "$1"
    printf '[Service]\nEnvironment=SMB_CONF_PATH=%s\n' "$dir/other.conf" > "$1/site.conf"
}

# The same for every unit of the machine.
manager_environment() {
    mkdir -p /etc/systemd/system.conf.d
    printf '[Manager]\nDefaultEnvironment=SMB_CONF_PATH=%s\n' "$dir/other.conf" > /etc/systemd/system.conf.d/site.conf
}

# A no-break space (U+00A0), as text from a web page or a mail has it. It is
# not white space for Samba, so the name behind it is a parameter that does
# not exist, and the line has no effect.
nbsp=$(printf '\302\240')

in_share() { printf '\n[data]\n\tpath = /srv/data\n\t%s\n' "$1" >> "$conf"; }

if [ "$state" != client-only ]; then
    printf '#!/bin/sh\nexit 0\n' > "$hook"
    chmod 0755 "$hook"
fi

case $state in

    # ---- both CVEs -----------------------------------------------------------
    # smb.conf as the package wrote it.
    u18-file-server-default | r79-file-server-default | file-server-default | client-only | rhel9-own) ;;

    # As written by "samba-tool domain provision".
    u18-dc-default | u20-dc-default | u20-fixed-default | dc-provisioned) ad_dc < /dev/null ;;

    # ---- CVE-2020-1472: role -------------------------------------------------
    u18-classic-pdc-default)
        printf '%s\n' 'security = user' 'domain logons = yes' | write ;;
    u18-classic-bdc-default)
        printf '%s\n' 'security = user' 'domain logons = yes' 'domain master = no' | write ;;
    u18-member-that-is-a-pdc)
        printf '%s\n' 'server role = member server' 'security = user' 'domain logons = yes' | write ;;
    r75-dc-default | r79-dc-default)
        echo 'server role = classic primary domain controller' | write ;;
    r79-dc-no)
        printf '%s\n' 'server role = classic primary domain controller' 'server schannel = no' | write ;;
    u18-spelled-role-two-words) echo 'server role = Domain Controller' | write; ad_dc_units ;;
    u18-spelled-role-joined) echo 'server role = activedirectorydomaincontroller' | write; ad_dc_units ;;
    u18-spelled-role-bdc) echo 'server role = classic backup domain controller' | write ;;

    # ---- CVE-2020-1472: server schannel ----------------------------------------
    u20-dc-no | u20-fixed-with-no) echo 'server schannel = no' | ad_dc ;;
    u20-dc-auto) echo 'server schannel = auto' | ad_dc ;;
    u18-dc-yes) echo 'server schannel = yes' | ad_dc ;;
    u20-dc-no-then-yes) printf '%s\n' 'server schannel = no' 'log level = 1' 'server schannel = yes' | ad_dc ;;

    u20-spelled-name-joined) echo 'ServerSchannel=No' | ad_dc ;;
    u20-spelled-name-two-spaces) echo 'server  schannel = no' | ad_dc ;;
    u20-spelled-name-tab) printf 'server\tschannel = no\n' | ad_dc ;;
    u20-spelled-name-letters) echo 'ser ver schan nel = n o' | ad_dc ;;
    u20-spelled-value-false) echo 'server schannel = False' | ad_dc ;;
    u20-spelled-value-zero) echo 'server schannel = 0' | ad_dc ;;
    u20-spelled-value-auto) echo 'server schannel = AUTO' | ad_dc ;;

    u20-section-none)
        ad_dc < /dev/null
        sed -i '1i server schannel = no' "$conf" ;;
    u20-section-globals)
        echo 'server schannel = no' | ad_dc
        sed -i 's/^\[global\]$/[globals]/' "$conf" ;;
    u20-section-spaces)
        echo 'server schannel = no' | ad_dc
        sed -i 's/^\[global\]$/[ glo bal ]/' "$conf" ;;
    u20-section-second)
        ad_dc < /dev/null
        printf '\n[GLOBAL]\n\tserver schannel = no\n' >> "$conf" ;;

    u20-two-spellings-unsafe-last) printf '%s\n' 'server schannel = yes' 'ServerSchannel = no' | ad_dc ;;
    u18-yes-in-a-share)
        ad_dc < /dev/null
        in_share 'server schannel = yes' ;;
    u18-continuation-swallows-yes)
        printf '%s\n' 'comment = x \' 'server schannel = yes' | ad_dc ;;
    u20-continuation-hides-value)
        printf '%s\n' 'server schannel = \' 'no' | ad_dc ;;
    u20-continuation-hides-name)
        printf '%s\n' 'server \' 'schannel = no' | ad_dc ;;

    # ---- CVE-2020-1472: other files ----------------------------------------------
    u20-include-no)
        echo 'server schannel = no' > "$dir/inc.conf"
        echo "include = $dir/inc.conf" | ad_dc ;;
    u18-yes-then-include-no)
        echo 'server schannel = no' > "$dir/inc.conf"
        printf '%s\n' 'server schannel = yes' "include = $dir/inc.conf" | ad_dc ;;
    u18-role-in-include)
        echo 'server role = dc' > "$dir/inc.conf"
        echo "include = $dir/inc.conf" | write
        ad_dc_units ;;
    u20-include-in-share)
        printf '[global]\nserver schannel = no\n' > "$dir/inc.conf"
        ad_dc < /dev/null
        in_share "include = $dir/inc.conf" ;;
    u20-include-spelled)
        echo 'server schannel = no' > "$dir/inc.conf"
        echo "In Clude = $dir/inc.conf" | ad_dc ;;
    u20-include-harmless)
        printf '[data]\n\tpath = /srv/data\n' > "$dir/shares.conf"
        echo "include = $dir/shares.conf" | ad_dc ;;
    u20-registry-backend | u20-registry-include)
        # The registry is a database that only root can read.
        echo 'workgroup = LAB' | write
        net conf setparm global 'server role' 'classic primary domain controller'
        net conf setparm global 'server schannel' 'no'
        case $state in
            u20-registry-backend) printf '[global]\n\tconfig backend = registry\n' > "$conf" ;;
            u20-registry-include) echo 'include = registry' | write ;;
        esac ;;
    u20-config-file)
        printf '[global]\n\tworkgroup = LAB\n\tserver role = classic primary domain controller\n\tserver schannel = no\n' > "$dir/other.conf"
        echo "config file = $dir/other.conf" | write
        smbd_says ;;
    u20-options-value) ad_dc < /dev/null; echo 'SMBDOPTIONS="--option=serverschannel=no"' > "$options" ;;
    u20-options-other-file)
        ad_dc < /dev/null
        sed 's/^\[global\]$/[global]\n\tserver schannel = no/' "$conf" > "$dir/other.conf"
        echo "SAMBAOPTIONS=\"-s $dir/other.conf\"" > "$options" ;;
    u20-options-environment)
        ad_dc < /dev/null
        sed 's/^\[global\]$/[global]\n\tserver schannel = no/' "$conf" > "$dir/other.conf"
        echo "SMB_CONF_PATH=$dir/other.conf" > "$options" ;;
    u20-unit-dropin)
        # A classic domain controller runs smbd, so the drop-in is for smbd.
        echo 'server role = classic primary domain controller' | write
        sed 's/^\[global\]$/[global]\n\tserver schannel = no/' "$conf" > "$dir/other.conf"
        mkdir -p "$units/smbd.service.d"
        printf '[Service]\nEnvironment=SMB_CONF_PATH=%s\n' "$dir/other.conf" > "$units/smbd.service.d/site.conf"
        export SMB_CONF_PATH="$dir/other.conf"
        smbd_says ;;

    # ---- CVE-2020-1472: found while breaking (break.md) --------------------------
    u18-no-break-space) printf '%s\n' "${nbsp}server schannel = yes" | ad_dc ;;
    u20-no-break-space-after-no)
        printf '%s\n' 'server schannel = no' 'log level = 1' "${nbsp}server schannel = yes" | ad_dc ;;
    u20-no-break-space-role)
        printf '%s\n' 'server schannel = no' "${nbsp}server role = standalone server" | ad_dc ;;
    u18-comment-while-running)
        # The safe line comes with a comment while smbd runs. smbd ignores the
        # value and goes on. Its answers are kept, and it is stopped again.
        echo 'server role = classic primary domain controller' | write
        mkdir -p /usr/local/share/lab /run/samba
        smbd -D < /dev/null > /dev/null 2>&1
        sleep 2
        sed -i 's/^\[global\]$/[global]\n\tserver schannel = yes # CVE-2020-1472/' "$conf"
        {
            smbcontrol smbd reload-config
            sleep 1
            smbcontrol smbd ping
            echo "log.smbd: $(grep -c "Ignoring invalid value 'yes # CVE-2020-1472'" /var/log/samba/log.smbd)"
        } 2>&1 | sed 's/ from pid [0-9]*//' > /usr/local/share/lab/smbd-reload.txt
        kill "$(cat /run/samba/smbd.pid)"
        sleep 1
        rm -rf /run/samba/* /var/log/samba/* 2> /dev/null || true ;;
    u18-section-in-quotes)
        ad_dc < /dev/null
        printf '\n["global"]\n\tserver schannel = yes\n' >> "$conf" ;;
    u20-dropin-for-a-prefix)
        ad_dc < /dev/null
        echo 'server schannel = no' | other_file
        dropin "$units/samba-.service.d" ;;
    u20-dropin-below-usr)
        # A classic domain controller, so that smbd shows which file it reads.
        echo 'server role = classic primary domain controller' | write
        echo 'server schannel = no' | other_file
        dropin /usr/local/lib/systemd/system/smbd.service.d
        export SMB_CONF_PATH="$dir/other.conf"
        smbd_says ;;
    u20-manager-environment)
        ad_dc < /dev/null
        echo 'server schannel = no' | other_file
        manager_environment ;;
    u20-config-on-another-file-system | config-on-another-file-system)
        # What an image of the root file system has when the file lies on
        # another one. In a container the same happens with a volume.
        rm "$conf"
        ln -s /srv/samba/smb.conf "$conf" ;;
    u14-value-ignored-comment)
        printf '%s\n' 'server role = classic primary domain controller' 'server schannel = yes # CVE-2020-1472' | write
        smbd_starts ;;
    u14-value-ignored-quotes)
        printf '%s\n' 'server role = classic primary domain controller' 'server schannel = "yes"' | write
        smbd_starts ;;
    u14-upstart-override)
        # Upstart then starts smbd with the other file.
        echo 'server role = classic primary domain controller' | other_file
        printf 'exec smbd -F -s %s\n' "$dir/other.conf" > /etc/init/smbd.override ;;

    # ---- CVE-2020-1472: less sight ---------------------------------------------
    u20-unreadable)
        echo 'server schannel = no' | ad_dc
        chmod 0600 "$conf" ;;
    u20-not-utf8)
        printf 'server schannel = no\nserver string = B\374ro\n' | ad_dc ;;
    u20-no-smb-conf) rm "$conf" ;;

    # ---- CVE-2025-10230: vulnerable by setting -----------------------------------
    dc-wins-hook | fixed | d12-backport-affected | d12-backport-fixed | d13-without-ad-dc-package \
        | rhel9-third-party-dc | alpine-321 | alpine-322 | debian-11)
        { echo 'wins support = yes'; wins_hook; } | ad_dc ;;
    dc-hook-path-missing)
        rm "$hook"
        printf '%s\n' 'wins support = yes' 'wins hook = /nonexistent' | ad_dc ;;
    dc-hook-empty-then-set)
        { printf '%s\n' 'wins support = yes' 'wins hook =' 'log level = 1'; wins_hook; } | ad_dc ;;
    dc-wins-hook-unit-disabled)
        { echo 'wins support = yes'; wins_hook; } | ad_dc
        rm "$units/multi-user.target.wants/samba-ad-dc.service" ;;

    # ---- CVE-2025-10230: off -----------------------------------------------------
    dc-wins-no) { echo 'wins support = no'; wins_hook; } | ad_dc ;;
    dc-hook-empty) printf '%s\n' 'wins support = yes' 'wins hook =' | ad_dc ;;
    standalone-wins-hook) { printf '%s\n' 'server role = standalone server' 'wins support = yes'; wins_hook; } | write ;;
    member-wins-hook) { printf '%s\n' 'server role = member server' 'security = ads' 'wins support = yes'; wins_hook; } | write ;;
    dc-hook-without-wins) wins_hook | ad_dc ;;
    dc-wins-without-hook) echo 'wins support = yes' | ad_dc ;;
    no-role-wins-hook) { echo 'wins support = yes'; wins_hook; } | write ;;
    dc-netbios-off) { printf '%s\n' 'wins support = yes' 'disable netbios = yes'; wins_hook; } | ad_dc ;;

    # ---- CVE-2025-10230: other files -----------------------------------------------
    dc-hook-in-include)
        wins_hook > "$dir/inc.conf"
        printf '%s\n' 'wins support = yes' "include = $dir/inc.conf" | ad_dc ;;
    all-three-in-include)
        { printf '%s\n' 'server role = active directory domain controller' 'wins support = yes'; wins_hook; } > "$dir/dc.conf"
        include_in_packaged "$dir/dc.conf"
        ad_dc_units ;;
    file-server-with-include)
        printf '[data]\n   path = /srv/data\n' > "$dir/shares.conf"
        include_in_packaged "$dir/shares.conf" ;;
    dc-include-spelled)
        wins_hook > "$dir/inc.conf"
        printf '%s\n' 'wins support = yes' "In Clude = $dir/inc.conf" | ad_dc ;;
    options-other-file)
        ad_dc < /dev/null
        sed "s|^\[global\]\$|[global]\n\twins support = yes\n\twins hook = $hook|" "$conf" > "$dir/dc.conf"
        echo "SAMBAOPTIONS=\"-s $dir/dc.conf\"" > "$options" ;;
    options-hook)
        echo 'wins support = yes' | ad_dc
        echo "SAMBAOPTIONS=\"--option=winshook=$hook\"" > "$options" ;;
    unit-dropin)
        ad_dc < /dev/null
        sed "s|^\[global\]\$|[global]\n\twins support = yes\n\twins hook = $hook|" "$conf" > "$dir/dc.conf"
        mkdir -p "$units/samba-ad-dc.service.d"
        printf '[Service]\nEnvironment=SMB_CONF_PATH=%s\n' "$dir/dc.conf" > "$units/samba-ad-dc.service.d/site.conf" ;;

    # ---- CVE-2025-10230: spelling ------------------------------------------------
    dc-spelled-names)
        printf '%s\n' 'ServerRole = DC' 'winssupport = On' "WinsHook = $hook" | write
        ad_dc_units ;;
    dc-spelled-values-true)
        { printf '%s\n' 'server role = dc' 'wins support = TRUE'; wins_hook; } | write
        ad_dc_units ;;
    dc-spelled-values-on)
        { printf '%s\n' 'server role = Domain Controller' 'wins support = on'; wins_hook; } | write
        ad_dc_units ;;
    dc-spelled-values-1)
        { printf '%s\n' 'server role = activedirectorydomaincontroller' 'wins support = 1'; wins_hook; } | write
        ad_dc_units ;;
    dc-hook-looks-empty-quotes) printf '%s\n' 'wins support = yes' 'wins hook = ""' | ad_dc ;;
    dc-hook-looks-empty-comment) printf '%s\n' 'wins support = yes' 'wins hook = # none' | ad_dc ;;
    dc-hook-looks-empty-comma) printf '%s\n' 'wins support = yes' 'wins hook = ,' | ad_dc ;;
    dc-two-spellings) { wins_hook; printf '%s\n' 'wins support = no' 'WinsSupport = yes'; } | ad_dc ;;
    dc-safe-line-in-a-share)
        ad_dc < /dev/null
        # "before any section": Samba reads these lines as global ones.
        sed -i "1i wins support = yes\nwins hook = $hook" "$conf"
        sed -i 's/^\[sysvol\]$/[sysvol]\n\twins support = no/' "$conf" ;;
    dc-continuation)
        { wins_hook; printf '%s\n' 'wins support = yes' 'comment = x \' 'wins support = no'; } | ad_dc ;;

    # ---- CVE-2025-10230: found while breaking (break.md) ---------------------------
    dc-no-break-space)
        { echo 'wins support = yes'; wins_hook; printf '%s\n' "${nbsp}wins support = no"; } | ad_dc ;;
    dc-no-break-space-role)
        { echo 'wins support = yes'; wins_hook; printf '%s\n' "${nbsp}server role = standalone server"; } | ad_dc ;;
    dc-section-in-quotes)
        { echo 'wins support = yes'; wins_hook; } | ad_dc
        printf '\n["global"]\n\twins support = no\n' >> "$conf" ;;
    dropin-for-a-prefix)
        ad_dc < /dev/null
        { echo 'wins support = yes'; wins_hook; } | other_file
        dropin "$units/samba-ad-.service.d" ;;
    dropin-below-usr)
        ad_dc < /dev/null
        { echo 'wins support = yes'; wins_hook; } | other_file
        dropin /usr/local/lib/systemd/system/samba-ad-dc.service.d ;;
    manager-environment)
        ad_dc < /dev/null
        { echo 'wins support = yes'; wins_hook; } | other_file
        manager_environment ;;

    # ---- CVE-2025-10230: less sight ------------------------------------------------
    unreadable)
        { echo 'wins support = yes'; wins_hook; } | ad_dc
        chmod 0600 "$conf" ;;
    not-utf8)
        { echo 'wins support = yes'; wins_hook; printf 'server string = B\374ro\n'; } | ad_dc ;;

    *)
        echo "samba-state.sh: unknown state $state" >&2
        exit 2
        ;;
esac
