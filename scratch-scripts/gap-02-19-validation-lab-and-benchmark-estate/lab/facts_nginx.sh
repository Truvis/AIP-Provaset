echo "ver=$(nginx -v 2>&1)"
echo "pkg=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || dpkg-query -W -f='${Version}' nginx-light 2>/dev/null)"
echo "resolver_directives=$(nginx -T 2>/dev/null | grep -c -E '^[[:space:]]*resolver[[:space:]]')"
