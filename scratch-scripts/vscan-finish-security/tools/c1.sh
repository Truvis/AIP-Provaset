S=/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-security
R=$S/c1root; mkdir -p $R/etc/cups $R/etc/nginx $R/var/lib/dpkg; printf 'ID=debian\nVERSION_ID="12"\n' > $R/etc/os-release
printf 'Package: cups-browsed\nVersion: 1.28.17-3\nSource: cups-filters\n\n' > $R/var/lib/dpkg/status
printf 'BrowseRemoteProtocols cups \xc2\x9b2J\xc2\x9d0;pwned\xc2\x9c \x7f\xe2\x80\xae\n' > $R/etc/cups/cups-browsed.conf
$S/vscan scan --target rootfs:$R --content /home/user/vscan/content --allow-unsigned 2>/dev/null > $S/c1.json
python3 - <<'PY'
b=open("/tmp/claude-0/s/972188543131/scratchpad/vscan-finish-security/c1.json","rb").read()
print("raw U+009B in JSON:", b.count(b"\xc2\x9b"), "raw DEL:", b.count(b"\x7f"), "raw U+202E:", b.count(b"\xe2\x80\xae"), "ESC:", b.count(b"\x1b"))
PY
