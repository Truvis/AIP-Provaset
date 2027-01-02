# shellcheck shell=sh disable=SC2034 # the scripts use the names set here
# What a backup of the console is made of. The scripts on a machine and the
# container "backup" of compose.yaml read this file after common.sh, so a backup
# of the one can be brought back with the other. It does nothing by itself.

# key_digest names a master key without telling it. A key that somebody typed in
# again may have other line ends.
key_digest() { tr -d ' \t\r\n' <"$1" | sha256sum | cut -d' ' -f1; }

# pack_backup <directory> <name> <program> <digest of the master key> writes one
# backup and sets BACKUP to its file. The caller has put the copy of the database
# into $TEMP_DIR/backup/provaset-console/console, and what else belongs to it. The
# master key is left out on purpose. What stands in the file about it is a digest,
# so that a restore can tell the right key from another.
BACKUP=
pack_backup() {
    pack=$TEMP_DIR/backup/provaset-console
    # The content and the key that signs it on this machine. Without them the
    # findings that came from version data would have nothing to rest on.
    for part in signing content trust; do
        mkdir -p "$pack/$part"
        cp -R -- "$DATA_DIR/$part/." "$pack/$part/"
    done
    {
        say "format 1"
        say "made $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        say "program $3"
        say "master-key-sha256 $4"
    } >"$pack/about.txt"
    (cd "$pack" && find . -type f -exec sha256sum {} +) | sort -k 2 >"$TEMP_DIR/sums"
    mv -- "$TEMP_DIR/sums" "$pack/SHA256SUMS"
    BACKUP=$1/$2.tar.gz
    (umask 077 && tar -C "$TEMP_DIR/backup" --owner=0 --group=0 --numeric-owner -czf "$BACKUP.part" provaset-console) || {
        rm -f -- "$BACKUP.part"
        fail "The backup could not be written to $1." "Is the disk full? df -h $1"
    }
    mv -- "$BACKUP.part" "$BACKUP"
    rm -rf -- "$TEMP_DIR/backup"
}

# open_backup <file> unpacks a backup into $TEMP_DIR/unpacked, sets FROM to what
# is in it, and refuses one that is damaged or is none.
FROM=
open_backup() {
    step "Look at the backup"
    need_space "$DATA_DIR" "$(($(wc -c <"$1") * 6 / 1024 + 20480))" "unpacking the backup"
    tar -tzf "$1" >"$TEMP_DIR/names" 2>/dev/null || fail "This is not a backup of the console, or it is damaged: $1"
    if grep -qvE '^provaset-console(/|$)' "$TEMP_DIR/names" || grep -qE '(^|/)\.\.(/|$)' "$TEMP_DIR/names" || tar -tvzf "$1" | grep -qv '^[-d]'; then
        fail "This file has something in it that no backup of the console has. It was not unpacked."
    fi
    mkdir "$TEMP_DIR/unpacked"
    tar -C "$TEMP_DIR/unpacked" --no-same-owner --no-same-permissions -xzf "$1"
    FROM=$TEMP_DIR/unpacked/provaset-console
    for part in about.txt SHA256SUMS console/console.db; do
        [ -s "$FROM/$part" ] || fail "This backup is not complete: $1"
    done
    (cd "$FROM" && sha256sum --check --quiet --strict SHA256SUMS) >"$TEMP_DIR/sums.log" 2>&1 || fail "This backup is damaged: $(plain <"$TEMP_DIR/sums.log" | head -n 1)" "Take another one: $LIST_BACKUPS"
    grep -qx 'format 1' "$FROM/about.txt" || fail "This backup was made by a newer version of the project." "Get that version first."
    say "Made: $(sed -n 's/^made //p' "$FROM/about.txt" | plain), by version $(sed -n 's/^program //p' "$FROM/about.txt" | plain | sed 's/ unknown$//')"
}
LIST_BACKUPS='scripts/restore-console.sh --list'

# backup_key prints the digest of the master key that a backup belongs to.
backup_key() { sed -n 's/^master-key-sha256 //p' "$FROM/about.txt"; }

# signs_otherwise says whether the backup has another key that signs content than
# this machine. Then its content comes back with it. Otherwise what is here is the
# same or newer.
signs_otherwise() {
    for signing in "$FROM"/signing/dev-*.private.json; do
        [ -e "$signing" ] || continue
        cmp -s -- "$signing" "$DATA_DIR/signing/${signing##*/}" || return 0
    done
    return 1
}

# free_kb <directory> prints the free space of its disk in KB, used_kb how much it takes.
free_kb() { df -Pk -- "$1" | awk 'NR == 2 {print $4}'; }
used_kb() { du -skL -- "$@" 2>/dev/null | awk '{n += $1} END {print n + 0}'; }
# need_space <directory> <KB> <for what>
need_space() {
    [ "$(free_kb "$1")" -gt "$2" ] ||
        fail "The disk is too full for $3: it needs $(($2 / 1024 + 1)) MB, and $(($(free_kb "$1") / 1024)) MB are free in $1." "Nothing was changed. \"sudo docker image prune\" and \"sudo docker builder prune\" often free space."
}
