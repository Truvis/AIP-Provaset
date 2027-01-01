#!/bin/sh
# Puts a PHP-FPM fixture into its state during the image build.
#
# usage: php-state.sh <place> [rules file]
#
#   rules          rules in conf.d of nginx, nginx and FPM run
#   default        both packages with their packaged configuration
#   include        rules in a snippet that a site includes
#   main-0600      rules in nginx.conf, which only root can read
#   no-pathinfo    rules in conf.d, and cgi.fix_pathinfo=0 in php.ini
#   fpm-stopped    rules in conf.d, the unit of FPM disabled, FPM stopped
#   tcp            FPM listens on TCP, no web server on this machine
#   tcp-static     the same, and an nginx that serves static files only
#   second-pool    rules in conf.d, and a second FPM pool on TCP
#   lighttpd       lighttpd passes requests to FPM and does not look for the file
#   no-php         rules in conf.d of nginx, FPM is not started
#   no-web         neither a web server nor FPM
#
# Environment: LAB_FPM is the command that starts FPM in the background,
# LAB_FPM_DIR the directory of its configuration, LAB_SOCKET its socket.
# LAB_FPM_LISTEN replaces the address in the rules where FPM listens on TCP.
#
# No fixture gets a request for a PHP file, and there is no PHP file.
set -eu

place=$1
rules=${2:-}
conf=/etc/nginx
fpm_dir=${LAB_FPM_DIR:-/etc/php/7.3/fpm}
pool_dir=${LAB_POOL_DIR:-$fpm_dir/pool.d}
fpm=${LAB_FPM:-"/usr/sbin/php-fpm7.3 --daemonize --fpm-config $fpm_dir/php-fpm.conf"}
fpm_run=${LAB_FPM_RUN:-/run/php}
nginx=${LAB_NGINX:-"/usr/sbin/nginx -g 'daemon on; master_process on;'"}
lab=/usr/local/lib/lab
here=$(dirname "$0")

mkdir -p "$lab" /srv/app
start() { printf '%s\n' "mkdir -p $fpm_run" "$@" > "$lab/start"; }

# See nginx-state.sh: no IPv6 in the containers.
without_ipv6() {
    for f in "$conf/sites-available/default" "$conf/conf.d/default.conf" "$conf/nginx.conf"; do
        [ -f "$f" ] && sed -i '/^[[:space:]]*listen[[:space:]]*\[::\]/d' "$f"
    done
    return 0
}

rules_text() {
    if [ -n "${LAB_FPM_LISTEN:-}" ]; then
        sed "s|unix:/run/php/php7.3-fpm.sock|$LAB_FPM_LISTEN|" "$rules"
    else
        cat "$rules"
    fi
}

# The rules in a server block. A rules file that brings its own keeps it.
server_block() {
    if [ "$(head -n 1 "$rules")" = "server {" ]; then
        rules_text
    else
        echo "server {"
        echo "    listen 8080;"
        echo "    root /srv/app;"
        rules_text
        echo "}"
    fi
}

site() {
    rm -f "$conf/sites-enabled/default" "$conf/conf.d/default.conf"
    server_block > "$conf/conf.d/lab.conf"
    cp "$here/rules/marker.conf" "$conf/conf.d/marker.conf"
}

# A field that can hold a secret. No report may show the value.
marker_in_pool() { printf '%s\n' 'env[DB_PASSWORD] = lab-marker-secret' >> "$pool_dir/www.conf"; }

pool_listens_on() {
    test "$(grep -c '^listen = ' "$pool_dir/www.conf")" = 1
    sed -i "s|^listen = .*|listen = $1|" "$pool_dir/www.conf"
}

without_ipv6
case $place in
    rules)
        site; marker_in_pool
        start "$fpm" "$nginx"
        ;;
    default)
        start "$fpm" "$nginx"
        ;;
    include)
        rm -f "$conf/sites-enabled/default"
        cp "$rules" "$conf/snippets/app-php.conf"
        echo 'server { listen 8080; root /srv/app; include snippets/app-php.conf; }' > "$conf/sites-enabled/app"
        marker_in_pool
        start "$fpm" "$nginx"
        ;;
    main-0600)
        { echo "pid /run/nginx.pid;"; echo "events {}"; echo "http {"; server_block; echo "}"; } > "$conf/nginx.conf"
        chmod 0600 "$conf/nginx.conf"
        marker_in_pool
        start "$fpm" "$nginx"
        ;;
    no-pathinfo)
        site; marker_in_pool
        sed -i 's/^;cgi.fix_pathinfo=1$/cgi.fix_pathinfo=0/' "$fpm_dir/php.ini"
        grep -qx 'cgi.fix_pathinfo=0' "$fpm_dir/php.ini"
        start "$fpm" "$nginx"
        ;;
    fpm-stopped)
        site; marker_in_pool
        # What "systemctl disable php7.3-fpm" does.
        rm /etc/systemd/system/multi-user.target.wants/php7.3-fpm.service
        update-rc.d php7.3-fpm disable
        start "$nginx"
        ;;
    tcp)
        pool_listens_on 0.0.0.0:9000; marker_in_pool
        start "$fpm"
        ;;
    tcp-static)
        pool_listens_on 0.0.0.0:9000; marker_in_pool
        start "$fpm" "$nginx"
        ;;
    second-pool)
        site; marker_in_pool
        sed -e 's/^\[www\]$/[api]/' -e 's|^listen = .*|listen = 0.0.0.0:9001|' "$pool_dir/www.conf" > "$pool_dir/api.conf"
        start "$fpm" "$nginx"
        ;;
    lighttpd)
        cat > /etc/lighttpd/conf-enabled/15-lab-fpm.conf <<'CONF'
server.modules += ( "mod_fastcgi" )
fastcgi.server = ( ".php" => ((
    "socket" => "/run/php/php7.3-fpm.sock",
    "check-local" => "disable"
)))
CONF
        marker_in_pool
        start "$fpm" "mkdir -p /run/lighttpd" "chown www-data:www-data /run/lighttpd" "/usr/sbin/lighttpd -f /etc/lighttpd/lighttpd.conf"
        ;;
    no-php)
        site
        start "$nginx"
        ;;
    no-web)
        ;;
    *)
        echo "php-state.sh: unknown place $place" >&2
        exit 2
        ;;
esac
