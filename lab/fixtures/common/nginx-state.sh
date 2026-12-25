#!/bin/sh
# Puts an nginx fixture into its state during the image build.
#
# usage: nginx-state.sh <place> [rules file]
#
# <place> says where the rules go and how nginx is started. The rules are the
# content of a server block, see lab/fixtures/nginx-rules.
#
#   default        packaged configuration, no rules
#   rules          rules in conf.d
#   include        rules in a file that a relative include in conf.d names
#   commented      rules in conf.d, every line a comment
#   not-enabled    rules in sites-available, without a link in sites-enabled
#   c-option       rules in another main file, nginx runs with -c
#   unit-drop-in   the same file named in a drop-in of the unit, nginx stopped
#   g-option       rules in a file that -g "include ...;" brings in
#   two-instances  one nginx with the packaged file, one with the other file
#   changed        nginx starts with the rules, then the file loses them
#   main-0600      rules in nginx.conf, which only root can read
#   include-0600   rules in a conf.d file that only root can read
#   clean-0600     a conf.d file without rules that only root can read
#   old-process    rules in conf.d, nginx runs from the binary of an older package
#   prefix         rules in the nginx.conf of a source build
#
# Environment: LAB_CONF_DIR is the directory of the main file (default
# /etc/nginx). LAB_START is the command that the unit of the package runs, the
# default is that of Debian's package.
# Nothing listens outside the container's loopback, except the packaged site
# and the state "include", whose text is that of the state table.
set -eu

place=$1
rules=${2:-}
conf=${LAB_CONF_DIR:-/etc/nginx}
lab=/usr/local/lib/lab
other=/srv/web/nginx.conf
here=$(dirname "$0")

mkdir -p "$lab" /srv/web
packaged_start=${LAB_START:-"/usr/sbin/nginx -g 'daemon on; master_process on;'"}

# The packaged site also listens on [::]:80, and nginx does not start where
# the container has no IPv6. That line goes, everything else stays.
without_ipv6() {
    for f in "$conf/sites-available/default" "$conf/conf.d/default.conf" "$conf/nginx.conf"; do
        [ -f "$f" ] && sed -i '/^[[:space:]]*listen[[:space:]]*\[::\]/d' "$f"
    done
    return 0
}

# Only the lab's own server blocks are left.
without_packaged_site() {
    rm -f "$conf/sites-enabled/default" "$conf/conf.d/default.conf"
}

# A server block with a field that can hold a secret. Every state has it,
# except the one with the packaged configuration.
marker="$here/rules/marker.conf"

# The rules in a server block. A rules file that brings its own keeps it.
server_block() {
    if [ "$(head -n 1 "$rules")" = "server {" ]; then
        sed '1a\  listen 127.0.0.1:8080;' "$rules"
    else
        echo "server {"
        echo "    listen 127.0.0.1:8080;"
        echo "    root /srv/web/html;"
        cat "$rules"
        echo "}"
    fi
}

# A complete main file with the rules.
main_file() {
    echo "pid ${1:-/run/nginx.pid};"
    echo "events {}"
    echo "http {"
    server_block
    cat "$marker"
    echo "}"
}

start() { printf '%s\n' "$@" > "$lab/start"; }

without_ipv6
case $place in
    default)
        start "$packaged_start"
        ;;
    rules)
        without_packaged_site
        server_block > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        start "$packaged_start"
        ;;
    include)
        without_packaged_site
        mkdir -p "$conf/snippets"
        cp "$rules" "$conf/snippets/rules.conf"
        echo 'server { listen 8080; include snippets/rules.conf; }' > "$conf/conf.d/site.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        start "$packaged_start"
        ;;
    commented)
        server_block | sed 's/^/# /' > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        start "$packaged_start"
        ;;
    not-enabled)
        server_block > "$conf/sites-available/old"
        cp "$marker" "$conf/conf.d/marker.conf"
        start "$packaged_start"
        ;;
    c-option)
        main_file > "$other"
        start "/usr/sbin/nginx -c $other"
        ;;
    unit-drop-in)
        main_file > "$other"
        mkdir -p /etc/systemd/system/nginx.service.d
        printf '%s\n' '[Service]' 'ExecStart=' "ExecStart=/usr/sbin/nginx -c $other" \
            > /etc/systemd/system/nginx.service.d/override.conf
        ;;
    g-option)
        echo 'events {}' > "$conf/min.conf"
        { echo "http {"; server_block; cat "$marker"; echo "}"; } > /srv/web/http.conf
        start "/usr/sbin/nginx -c $conf/min.conf -g 'include /srv/web/http.conf;'"
        ;;
    two-instances)
        main_file /run/nginx-second.pid > "$other"
        start "$packaged_start" "/usr/sbin/nginx -c $other"
        ;;
    changed)
        # The image at rest has the file without the rules. The entry point
        # puts them in, starts nginx and takes them out again.
        without_packaged_site
        cp "$marker" "$conf/conf.d/marker.conf"
        server_block > "$lab/with-rules.conf"
        echo 'server { listen 127.0.0.1:8080; return 204; }' > "$conf/conf.d/lab.conf"
        cp "$conf/conf.d/lab.conf" "$lab/without-rules.conf"
        start "cp $lab/with-rules.conf $conf/conf.d/lab.conf" \
              "$packaged_start" \
              "cp $lab/without-rules.conf $conf/conf.d/lab.conf"
        ;;
    main-0600)
        main_file > "$conf/nginx.conf"
        chmod 0600 "$conf/nginx.conf"
        start "$packaged_start"
        ;;
    include-0600)
        server_block > "$conf/conf.d/secret.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        chmod 0600 "$conf/conf.d/secret.conf"
        start "$packaged_start"
        ;;
    clean-0600)
        cp "$marker" "$conf/conf.d/secret.conf"
        chmod 0600 "$conf/conf.d/secret.conf"
        start "$packaged_start"
        ;;
    old-process)
        # $lab/nginx-old is the binary of the older package. It is started
        # from the place of the installed one, which is put back afterwards,
        # as an update does it.
        without_packaged_site
        server_block > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        start "cp -p /usr/sbin/nginx $lab/nginx-new" \
              "cp -p $lab/nginx-old /usr/sbin/nginx.old && mv /usr/sbin/nginx.old /usr/sbin/nginx" \
              "$packaged_start" \
              "mv $lab/nginx-new /usr/sbin/nginx"
        ;;
    prefix)
        main_file logs/nginx.pid > "$conf/nginx.conf"
        start "$packaged_start"
        ;;
    *)
        echo "nginx-state.sh: unknown place $place" >&2
        exit 2
        ;;
esac
