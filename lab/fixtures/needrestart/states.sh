#!/bin/sh
# Puts a needrestart fixture into one state during the image build.
#
# usage: states.sh <state>
#
# <state> is an id of content/dossiers/CVE-2024-48990/states.yaml. A state
# that lists several spellings has a suffix per spelling.
set -eu

main=/etc/needrestart/needrestart.conf
extra=/etc/needrestart/conf.d

# The line that the vendor names is in the packaged file as a comment, exactly
# once. It is replaced where it stands.
setting() {
    test "$(grep -c '^#\$nrconf{interpscan} = 0;$' "$main")" = 1
    awk -v text="$1" '$0 == "#$nrconf{interpscan} = 0;" { print text; next } { print }' "$main" > "$main.new"
    cat "$main.new" > "$main"
    rm "$main.new"
}

case $1 in
    default | fixed-debian | fixed-backport) ;;
    workaround) setting '$nrconf{interpscan} = 0;' ;;
    override-in-conf-d)
        setting '$nrconf{interpscan} = 0;'
        echo '$nrconf{interpscan} = 1;' > "$extra/50-site.conf" ;;
    off-in-conf-d) echo '$nrconf{interpscan} = 0;' > "$extra/50-site.conf" ;;
    quoted-key-turns-on-again)
        setting '$nrconf{interpscan} = 0;'
        # Directly below the first line, so before conf.d is read.
        sed -i '/^\$nrconf{interpscan} = 0;$/a $nrconf{"interpscan"} = 1;' "$main" ;;
    perl-condition) setting '$nrconf{interpscan} = 0 unless 1;' ;;
    string-values) setting '$nrconf{interpscan} = "no";' ;;
    dead-text)
        # Perl stops reading at __END__. The packaged include is above it.
        printf '%s\n' '1;' '__END__' '$nrconf{interpscan} = 0;' >> "$main" ;;
    unreadable) chmod 0600 "$main" ;;
    removed-files-kept) dpkg --remove needrestart ;;
    *)
        echo "states.sh: unknown state $1" >&2
        exit 2
        ;;
esac
