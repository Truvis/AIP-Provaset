import sys, json, gzip, collections, re
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
import match as M
from common import *
# index with packageName as extra product alias
pairs = collections.Counter(); cves = collections.defaultdict(set)
for r in load2026(S + '/out/cve2026.jsonl.gz'):
    for a in r['affected']:
        v = (a.get('vendor') or '').strip(); names = []
        p = (a.get('product') or '').strip()
        if p and p.lower() not in ('n/a', 'unknown', 'unspecified'): names.append(p)
        pn = (a.get('packageName') or '').strip()
        if pn: names.append('PKG:' + pn.split('/')[-1])
        for nme in names:
            pairs[(v, nme)] += 1; cves[(v, nme)].add(r['id'])
exact = collections.defaultdict(list); normp = collections.defaultdict(list)
for (v, p) in pairs:
    q = p[4:] if p.startswith('PKG:') else p
    exact[q.lower()].append((v, p)); exact[(v + ' ' + q).lower()].append((v, p))
    for k in {M.nprod(q, v), M.nprod(q)}:
        if k: normp[k].append((v, p))
idx = (pairs, cves, exact, normp); M.init_fuzzy(idx)
pop = set(json.load(gzip.open(S + '/out/join_flags.json.gz')).keys())
deb = json.load(open(S + '/debian/tracker.json'))
cve2pk = collections.defaultdict(set)
for p, cv in deb.items():
    for c in cv: cve2pk[c].add(p)
top = json.load(open(S + '/inv/popcon_top500.json'))
truth = {t['name']: {c for c in deb.get(t['name'], {}) if c in pop} for t in top}
ALIAS = {'apache2': ['Apache HTTP Server', 'httpd'], 'expat': ['libexpat'], 'firefox-esr': ['Firefox', 'Firefox ESR'], 'libzstd': ['Zstandard', 'zstd'], 'xz-utils': ['xz', 'XZ Utils'], 'fuse3': ['libfuse'],
 'lcms2': ['Little CMS', 'little cms color engine'], 'python-urllib3': ['urllib3'], 'python-idna': ['idna'], 'nvidia-graphics-drivers': ['GPU Display Driver', 'NVIDIA GPU Display Driver', 'GeForce'],
 'qt6-base': ['Qt'], 'qtbase-opensource-src': ['Qt'], 'qt6-declarative': ['Qt'], 'qtdeclarative-opensource-src': ['Qt'], 'gst-plugins-bad1.0': ['GStreamer', 'gst-plugins-bad', 'gstreamer1-plugins-bad-free'],
 'gst-plugins-base1.0': ['gst-plugins-base', 'GStreamer', 'gstreamer1-plugins-base'], 'gstreamer1.0': ['GStreamer', 'gstreamer1'], 'llvm-toolchain-19': ['LLVM', 'llvm-project', 'llvm'], 'rtmpdump': ['librtmp', 'RTMPDump'],
 'texlive-bin': ['TeX Live', 'texlive'], 'zvbi': ['libzvbi'], 'policykit-1': ['polkit'], 'isc-dhcp': ['ISC DHCP', 'dhcp'], 'apr-util': ['Apache Portable Runtime Utility', 'APR-util'], 'libsoup2.4': ['libsoup'],
 'tiff': ['LibTIFF', 'libtiff'], 'gcc-14': ['GCC', 'gcc'], 'gcc-12': ['GCC', 'gcc'], 'libtimedate-perl': ['TimeDate'], 'liburi-perl': ['URI'], 'libhtml-parser-perl': ['HTML::Parser', 'HTML::Entities'],
 'libhttp-date-perl': ['HTTP::Date'], 'liberror-perl': ['Error'], 'evince-gtk3': ['Evince'], 'nss': ['NSS', 'Network Security Services'], 'lmdb': ['LMDB'], 'gpgme1.0': ['GPGME', 'gpgme'], 'cracklib2': ['cracklib'],
 'libcap2': ['libcap'], 'udisks2': ['udisks'], 'dbus': ['D-Bus'], 'shadow': ['shadow-utils'], 'qemu': ['QEMU', 'qemu-kvm'], 'libvirt': ['libvirt'], 'firmware-nonfree': ['linux-firmware'], 'libva': ['libva'],
 'python3.13': ['CPython', 'Python'], 'glibc': ['glibc', 'GNU C Library'], 'openssl': ['OpenSSL'], 'krb5': ['Kerberos', 'krb5', 'MIT Kerberos 5'], 'gnupg2': ['GnuPG'], 'openssh': ['OpenSSH'], 'cups': ['CUPS', 'OpenPrinting CUPS'],
 'libxml2': ['libxml2'], 'curl': ['curl', 'libcurl'], 'sqlite3': ['SQLite'], 'libpng1.6': ['libpng'], 'freetype': ['FreeType'], 'zlib': ['zlib'], 'bind9': ['BIND 9', 'BIND'], 'samba': ['Samba'], 'vim': ['Vim'], 'imagemagick': ['ImageMagick'],
 'ffmpeg': ['FFmpeg'], 'thunderbird': ['Thunderbird'], 'chromium': ['Chrome', 'Chromium'], 'libreoffice': ['LibreOffice'], 'postgresql-17': ['PostgreSQL'], 'mariadb': ['MariaDB'], 'nginx': ['nginx'], 'php8.4': ['PHP'], 'perl': ['Perl'],
 'ghostscript': ['Ghostscript'], 'poppler': ['Poppler'], 'gimp': ['GIMP'], 'vlc': ['VLC', 'VLC media player'], 'wireshark': ['Wireshark'], 'pipewire': ['PipeWire'], 'systemd': ['systemd'], 'sudo': ['sudo'], 'libssh2': ['libssh2'], 'gnutls28': ['GnuTLS'], 'nghttp2': ['nghttp2'], 'grub2': ['GRUB2', 'grub']}
def strip_ver(n): return re.sub(r'[-.]?\d+(\.\d+)*$', '', n) or n
res = {}
for t in top:
    p = t['name']; names = list(dict.fromkeys([p, strip_ver(p), p.replace('-', ' ')]))
    m = M.match(names, None, idx)
    r = {k: set().union(*[cves[vp] for vp in v]) if v else set() for k, v in m.items()}
    al = set()
    for a in ALIAS.get(p, []):
        for vp in exact.get(a.lower(), []): al |= cves[vp]
        for vp in normp.get(M.nprod(a), []): al |= cves[vp]
    r['alias'] = al; res[p] = r
def evalu(tiers, excl=('linux',)):
    tp = fp = fn = 0; ph = pf = pa = den = 0; fp_unknown = 0; fp_other = 0
    for p in truth:
        if p in excl: continue
        pred = set().union(*[res[p][t] for t in tiers]); T = truth[p]
        tp += len(pred & T); fn += len(T - pred)
        for c in pred - T:
            fp += 1
            if c in cve2pk: fp_other += 1
            else: fp_unknown += 1
        if T:
            den += 1; ph += bool(pred & T)
        if pred:
            pa += 1; pf += not (pred & T)
    return dict(tp=tp, fp=fp, fp_cve_tracked_under_other_pkg=fp_other, fp_cve_not_in_debian_tracker=fp_unknown, fn=fn, cve_precision=round(tp / max(1, tp + fp), 3),
                cve_precision_strict=round(tp / max(1, tp + fp_other), 3), cve_recall=round(tp / max(1, tp + fn), 3), product_recall='%d/%d=%.3f' % (ph, den, ph / den), false_link_products='%d/%d=%.3f' % (pf, pa, pf / max(1, pa)))
out = {}
for name, tiers in [('exact', ['exact']), ('exact+norm', ['exact', 'norm']), ('exact+norm+fuzzy', ['exact', 'norm', 'fuzzy']), ('exact+norm+alias(LLM)', ['exact', 'norm', 'alias']), ('all four', ['exact', 'norm', 'fuzzy', 'alias'])]:
    out[name] = evalu(tiers); print(name, out[name])
json.dump(out, open(S + '/out/deb_exp2.json', 'w'), indent=1)
