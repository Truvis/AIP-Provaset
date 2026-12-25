import json, sys, re, os, html
base = sys.argv[1]
def strip(s): return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', ' ', s or '')))
targets = [('2026-Nov','CVE-2026-108425',['debug logging','disabled by default']),
           ('2026-Dec','CVE-2026-125495',['Group Policy','targeting']),
           ('2026-Nov','CVE-2026-125495',['Group Policy','targeting']),
           ('2026-Jun','CVE-2026-49160',['MaxHeadersCount','5102602']),
           ('2026-Jan','CVE-2026-0386',['enabled by default','registry','hands-free','Hands-Free']),
           ('2026-Jan','CVE-2026-20833',['How to manage','RC4']),
           ('2024-Aug','CVE-2024-38163',['WinREVersion','WinRE']),
           ('2024-Apr','CVE-2022-0001',['FeatureSettingsOverride','0x00800000','8388608']),
           ('2024-Aug','CVE-2022-2601',['AvailableUpdates','0x400']),
           ('2024-Aug','CVE-2023-40547',['AvailableUpdates','0x400'])]
cache = {}
for m, cve, kws in targets:
    if m not in cache: cache[m] = json.load(open(os.path.join(base, m + '.json'), encoding='utf-8-sig'))
    d = cache[m]
    vs = [v for v in d['Vulnerability'] if v.get('CVE') == cve]
    print('==', m, cve, 'found' if vs else 'NOT FOUND')
    for v in vs:
        print('   title:', (v.get('Title') or {}).get('Value'))
        txt = ' || '.join(strip(n.get('Value')) for n in v.get('Notes', []) if n.get('Type') in (4, 1, 2, 5))
        for kw in kws:
            for mm in re.finditer(re.escape(kw), txt):
                s = max(0, mm.start() - 200); e = min(len(txt), mm.end() + 250)
                print('   [%s] ...%s...' % (kw, txt[s:e]))
                break
            else:
                print('   [%s] not present' % kw)
