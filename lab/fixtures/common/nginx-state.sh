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
#   unit-drop-in-waiting  the same where systemd runs and has not started it
#   changed        nginx starts with the rules, then the file loses them
#   main-0600      rules in nginx.conf, which only root can read
#   include-0600   rules in a conf.d file that only root can read
#   clean-0600     a conf.d file without rules that only root can read
#   old-process    rules in conf.d, nginx runs from the binary of an older package
#   prefix         rules in the nginx.conf of a source build
#   removed        rules in conf.d, then the package with the program is removed
#                  as "apt remove nginx" does it. nginx-common stays
#
# Counterexamples of the break step (content/dossiers/<ID>/break.md). In each
# the default file is clean and the running nginx has the rules:
#   g-empty        -g with an empty argument stands before -c
#   c-blank        the path behind -c has a blank
#   c-not-ascii    the path behind -c has a letter outside ASCII
#   c-removed      the file behind -c is gone after the start
#   short-title    nginx starts with an empty environment, which cuts its title
#   chroot         nginx runs in a chroot with a configuration of its own
#   include-escaped  the include that brings the rules has a backslash in it
#   dollar-brace   a "${" in a pattern stands before the rules
#   renamed-copy   a second nginx runs from a copy of the program named "web",
#                  without a master process
#   hidepid        /proc is mounted with hidepid=2 and the workers have the
#                  account that the lab scans with (needs a privileged container)
#   private-tmp    a drop-in gives the unit its own /tmp with the file of -c
#   bind-path      a drop-in puts another file over nginx.conf for the unit only
#   g-second-http  -g "include ...;" brings a second http block (nginx 1.4.6)
#   other-build    the source build in /usr/local/nginx runs, the package not
#   path-first     the package runs with the rules, a clean source build that
#                  does not run stands before it in PATH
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
    removed)
        without_packaged_site
        server_block > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        dpkg --remove nginx > /dev/null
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
    unit-drop-in-waiting)
        # The same under systemd: enabled, and not started yet.
        main_file > "$other"
        mkdir -p /etc/systemd/system/nginx.service.d
        printf '%s\n' '[Unit]' 'ConditionPathExists=/run/lab-go' '[Service]' 'ExecStart=' "ExecStart=/usr/sbin/nginx -c $other" \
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
        # puts them in, starts nginx and takes them out again. The pause is
        # there because the scanner knows the start of a process to two seconds.
        without_packaged_site
        cp "$marker" "$conf/conf.d/marker.conf"
        server_block > "$lab/with-rules.conf"
        echo 'server { listen 127.0.0.1:8080; return 204; }' > "$conf/conf.d/lab.conf"
        cp "$conf/conf.d/lab.conf" "$lab/without-rules.conf"
        start "cp $lab/with-rules.conf $conf/conf.d/lab.conf" \
              "$packaged_start" \
              "sleep 4" \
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
    g-empty)
        main_file > "$other"
        start 'EXTRA=' "/usr/sbin/nginx -g \"\$EXTRA\" -c $other"
        ;;
    c-blank)
        mkdir -p "/srv/web/my site"
        main_file > "/srv/web/my site/nginx.conf"
        start "/usr/sbin/nginx -c '/srv/web/my site/nginx.conf'"
        ;;
    c-not-ascii)
        dir=$(printf '/srv/web/b\303\274ro')
        mkdir -p "$dir"
        main_file > "$dir/nginx.conf"
        start "/usr/sbin/nginx -c $dir/nginx.conf"
        ;;
    c-removed)
        main_file > "$other"
        start "/usr/sbin/nginx -c $other" "mv $other $lab/removed.conf"
        ;;
    short-title)
        main_file > "$other"
        start "env -i /usr/sbin/nginx -c $other"
        ;;
    chroot)
        jail=/srv/jail
        mkdir -p "$jail/usr/sbin" "$jail/run" "$jail/var/log/nginx" "$jail/var/lib/nginx" \
            "$jail/usr/share/nginx" "$jail/srv/web/html" "$jail/etc" "$jail/dev"
        cp -p /usr/sbin/nginx "$jail/usr/sbin/"
        cp -r "$conf" /etc/passwd /etc/group /etc/nsswitch.conf "$jail/etc/"
        for l in $(ldd /usr/sbin/nginx | grep -oE '/[^ ]+'); do
            mkdir -p "$jail$(dirname "$l")"
            cp -L "$l" "$jail$l"
        done
        : > "$jail/dev/null"
        rm -f "$jail/etc/nginx/sites-enabled/default" "$jail/etc/nginx/modules-enabled/"*
        server_block > "$jail/etc/nginx/conf.d/lab.conf"
        cp "$marker" "$jail/etc/nginx/conf.d/marker.conf"
        start "chroot $jail /usr/sbin/nginx"
        ;;
    include-escaped)
        without_packaged_site
        server_block > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        sed -i 's#include /etc/nginx/conf.d/\*.conf;#include /etc/nginx/conf\\.d/*.conf;#' "$conf/nginx.conf"
        start "$packaged_start"
        ;;
    dollar-brace)
        without_packaged_site
        {
            echo 'server {'
            echo '    listen 127.0.0.1:8080;'
            echo '    location ~ ^/z${y {'
            grep -E '^ *(rewrite|set) ' "$rules"
            echo '    }'
            echo '    location /c/ { return 204; }'
            echo '}'
        } > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        start "$packaged_start"
        ;;
    renamed-copy)
        { echo 'master_process off;'; echo 'daemon off;'; main_file /run/web.pid; } > "$other"
        cp /usr/sbin/nginx /usr/local/bin/web
        start "$packaged_start" "/usr/local/bin/web -c $other > /dev/null 2>&1 &"
        ;;
    hidepid)
        { echo 'user nobody nogroup;'; main_file; } > "$other"
        start "/usr/sbin/nginx -c $other" "mount -o remount,hidepid=2 /proc"
        ;;
    private-tmp)
        main_file > /srv/web/template.conf
        mkdir -p /etc/systemd/system/nginx.service.d
        printf '%s\n' '[Service]' 'PrivateTmp=yes' 'ExecStartPre=' \
            'ExecStartPre=/bin/cp /srv/web/template.conf /tmp/nginx.conf' \
            'ExecStart=' 'ExecStart=/usr/sbin/nginx -c /tmp/nginx.conf' \
            > /etc/systemd/system/nginx.service.d/override.conf
        ;;
    bind-path)
        main_file > "$other"
        mkdir -p /etc/systemd/system/nginx.service.d
        printf '%s\n' '[Service]' "BindReadOnlyPaths=$other:$conf/nginx.conf" \
            > /etc/systemd/system/nginx.service.d/override.conf
        ;;
    g-second-http)
        { echo "http {"; server_block; cat "$marker"; echo "}"; } > /srv/web/http.conf
        start "/usr/sbin/nginx -g 'include /srv/web/http.conf;'"
        ;;
    other-build)
        main_file /run/other.pid > /usr/local/nginx/conf/nginx.conf
        start /usr/local/nginx/sbin/nginx
        ;;
    path-first)
        without_packaged_site
        server_block > "$conf/conf.d/lab.conf"
        cp "$marker" "$conf/conf.d/marker.conf"
        ln -s /usr/local/nginx/sbin/nginx /usr/local/sbin/nginx
        start /usr/sbin/nginx
        ;;
    *)
        echo "nginx-state.sh: unknown place $place" >&2
        exit 2
        ;;
esac
