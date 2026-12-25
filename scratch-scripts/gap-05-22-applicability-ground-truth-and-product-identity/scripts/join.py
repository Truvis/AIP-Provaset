#!/usr/bin/env python3
import sys, json, gzip, re, collections
S = sys.argv[1]; sys.path.insert(0, S + '/scripts')
from common import *
recs = {r['id']: r for r in load2026(S + '/out/cve2026.jsonl.gz')}
pop = set(recs)
sets = {k: set(v) & pop for k, v in json.load(open(S + '/out/sets.json'))['sets'].items()}
LANG = {'npm', 'PyPI', 'Maven', 'Go', 'crates.io', 'NuGet', 'Packagist', 'RubyGems', 'Hex', 'Pub', 'SwiftURL', 'GitHub Actions', 'CRAN', 'Bioconductor', 'Hackage', 'GHC', 'Julia', 'opam', 'VSCode'}
DISTRO_MAIN = {'Debian': 'debian', 'Ubuntu': 'ubuntu', 'Red Hat': 'redhat', 'SUSE': 'suse', 'openSUSE': 'suse'}
flags = collections.defaultdict(set)      # cve -> set of labels
eco_by_cve = collections.defaultdict(set)
osvcve_quality = collections.Counter()
for line in gzip.open(S + '/out/osv_summary.jsonl.gz', 'rt'):
    r = json.loads(line)
    if r['withdrawn']: continue
    oid = r['id']; pre = re.match(r'[A-Za-z]+', oid).group(0)
    for c in r['prim']:
        if pre == 'GHSA': flags[c].add('ghsa_reviewed')
        if pre == 'CVE':
            flags[c].add('osv_cve_record')
        for a in r['aff']:
            eco = a[0].split(':')[0]; usable = a[3] or a[4] or a[5] or a[6] > 0
            hasfix = a[3]
            if eco in LANG and usable:
                flags[c].add('osv_lang_eco'); eco_by_cve[c].add(eco)
                if hasfix: flags[c].add('osv_lang_eco_fixed')
            elif eco == 'WordPress' and usable:
                flags[c].add('osv_wordpress'); eco_by_cve[c].add('WordPress')
            elif eco == 'Linux' and usable:
                flags[c].add('osv_linux_kernel'); eco_by_cve[c].add('Linux')
            elif eco == 'Android' and usable:
                flags[c].add('osv_android'); eco_by_cve[c].add('Android')
            elif eco == '' and 'GIT' in a[2]:
                if a[3] or a[4]: flags[c].add('osv_git_range_bounded'); eco_by_cve[c].add('GIT')
                elif a[5]: flags[c].add('osv_git_range_open')
                if a[6] > 0: flags[c].add('osv_git_versions_enumerated')
            elif eco in DISTRO_MAIN and usable:
                flags[c].add('osv_' + DISTRO_MAIN[eco]); eco_by_cve[c].add(eco)
            elif eco and usable:
                flags[c].add('osv_other_distro'); eco_by_cve[c].add(eco)
        if pre == 'CVE' and not r['aff']:
            flags[c].add('osv_cve_no_affected')
for k, name in [('debian_tracker', 'debian'), ('redhat_vex', 'redhat'), ('suse_vex', 'suse'), ('msrc_cvrf', 'msrc')]:
    for c in sets[k]: flags[c].add(name)
for c in pop:
    f = flags[c]
    if 'osv_debian' in f: f.add('debian')
    if 'osv_ubuntu' in f: f.add('ubuntu')
    if 'osv_redhat' in f: f.add('redhat')
    if 'osv_suse' in f: f.add('suse')
VENDOR_CSAF = ['cisco_csaf', 'pan_csaf', 'siemens_csaf', 'se_csaf', 'aruba_csaf', 'cisa_csaf', 'msrc_csaf_vex', 'oracle_csaf']
for k in VENDOR_CSAF:
    for c in sets.get(k, ()): flags[c].add('vendor_csaf_nondistro')
for k in ['redhat_vex', 'suse_vex']:
    for c in sets[k]: flags[c].add('distro_csaf_vex')
GROUPS = {
    'osv_pkg_ecosystem (language registries)': lambda f: 'osv_lang_eco' in f,
    'osv_wordpress (plugin/theme slug)': lambda f: 'osv_wordpress' in f,
    'osv_linux_kernel ecosystem': lambda f: 'osv_linux_kernel' in f,
    'osv_git_range_bounded (repo + fixed/last_affected)': lambda f: 'osv_git_range_bounded' in f,
    'osv_android': lambda f: 'osv_android' in f,
    'ghsa_reviewed': lambda f: 'ghsa_reviewed' in f,
    'debian': lambda f: 'debian' in f,
    'ubuntu': lambda f: 'ubuntu' in f,
    'redhat': lambda f: 'redhat' in f,
    'suse': lambda f: 'suse' in f,
    'any_big4_distro': lambda f: bool(f & {'debian', 'ubuntu', 'redhat', 'suse'}),
    'osv_other_distro (Alma, Rocky, Alpine, AZL, openEuler, container vendors)': lambda f: 'osv_other_distro' in f,
    'vendor_csaf_nondistro (MSRC, Cisco, PAN, Siemens, SE, Aruba, CISA, Oracle)': lambda f: 'vendor_csaf_nondistro' in f,
    'distro_csaf_vex (Red Hat, SUSE)': lambda f: 'distro_csaf_vex' in f,
    'any_csaf_product_status': lambda f: bool(f & {'vendor_csaf_nondistro', 'distro_csaf_vex'}),
    'msrc': lambda f: 'msrc' in f,
}
STRUCT = {'osv_lang_eco', 'osv_wordpress', 'osv_linux_kernel', 'osv_git_range_bounded', 'osv_android', 'debian', 'ubuntu', 'redhat', 'suse', 'osv_other_distro', 'vendor_csaf_nondistro', 'distro_csaf_vex', 'msrc', 'ghsa_reviewed'}
STRUCT_STRICT = STRUCT - {'osv_git_range_bounded'}
GROUPS['UNION (any second structured source)'] = lambda f: bool(f & STRUCT)
GROUPS['UNION excluding OSV GIT-only conversions'] = lambda f: bool(f & STRUCT_STRICT)
GROUPS['RESIDUAL: CVE record only'] = lambda f: not (f & STRUCT)
GROUPS['RESIDUAL (strict): CVE record only or OSV GIT-only'] = lambda f: not (f & STRUCT_STRICT)
cat = {c: category_full(r) for c, r in recs.items()}
cats = ['wordpress', 'linux_kernel', 'small_php', 'vuldb_other', 'iot_fw_ics', 'oss', 'commercial_vendor', 'mitre', 'other_cna']
catn = collections.Counter(cat.values())
out = {'population': len(pop), 'category_sizes': dict(catn), 'groups': {}, 'by_cna': {}}
N = len(pop)
print('%-78s %7s %6s | ' % ('group', 'n', 'pct') + ' '.join('%9s' % c[:9] for c in cats))
print('%-78s %7d %6s | ' % ('(category size)', N, '') + ' '.join('%9d' % catn[c] for c in cats))
for g, fn in GROUPS.items():
    hit = [c for c in pop if fn(flags[c])]
    bc = collections.Counter(cat[c] for c in hit)
    out['groups'][g] = {'n': len(hit), 'pct': round(100 * len(hit) / N, 2), 'by_cat': {c: [bc[c], round(100 * bc[c] / max(1, catn[c]), 1)] for c in cats}}
    print('%-78s %7d %5.1f%% | ' % (g[:78], len(hit), 100 * len(hit) / N) + ' '.join('%8.1f%%' % (100 * bc[c] / max(1, catn[c])) for c in cats))
# ecosystems
ec = collections.Counter()
for c, es in eco_by_cve.items():
    for e in es: ec[e] += 1
out['ecosystem_cves'] = ec.most_common()
print('ecosystems (CVE count):', ec.most_common(45))
# top CNAs
cna_n = collections.Counter(r['cna'] for r in recs.values())
print('\nby CNA: n, union%, strict-union%, ghsa%, osv_lang%, osv_git%, osv_wp%, big4distro%, csaf%, msrc%')
for cna, n in cna_n.most_common(30):
    ids = [c for c, r in recs.items() if r['cna'] == cna]
    def p(fn): return round(100 * sum(1 for c in ids if fn(flags[c])) / n, 1)
    row = [n, p(GROUPS['UNION (any second structured source)']), p(GROUPS['UNION excluding OSV GIT-only conversions']), p(lambda f: 'ghsa_reviewed' in f), p(lambda f: 'osv_lang_eco' in f),
           p(lambda f: 'osv_git_range_bounded' in f), p(lambda f: 'osv_wordpress' in f), p(GROUPS['any_big4_distro']), p(GROUPS['any_csaf_product_status']), p(lambda f: 'msrc' in f)]
    out['by_cna'][cna] = row
    print('%-18s' % cna, row)
json.dump(out, open(S + '/out/join_results.json', 'w'), indent=1)
json.dump({c: sorted(f) for c, f in flags.items() if c in pop}, gzip.open(S + '/out/join_flags.json.gz', 'wt'))
