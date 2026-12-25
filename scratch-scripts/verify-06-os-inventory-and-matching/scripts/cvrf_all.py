import json, sys, re, glob, os
winre = re.compile(r'^(10\.0\.\d+\.\d+|6\.\d+\.\d+\.\d+)$')
order = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']
rows = []
for y in (2024, 2025, 2026):
    for mo in order:
        p = os.path.join(sys.argv[1], f'{y}-{mo}.json')
        d = json.load(open(p, encoding='utf-8-sig'))
        vulns = d.get('Vulnerability', [])
        win = set(); hp = 0
        for v in vulns:
            for r in v.get('Remediations', []) or []:
                fb = (r.get('FixedBuild') or '').strip()
                if winre.match(fb): win.add(v.get('CVE'))
                if r.get('SubType') == 'Security Hotpatch Update': hp += 1
        six = sum(1 for v in vulns if re.match(r'CVE-\d{4}-\d{6,}$', v.get('CVE') or ''))
        rows.append((y, mo, len(vulns), len(win), hp, six, os.path.getsize(p)))
for r in rows: print(r)
for y in (2024, 2025, 2026):
    w = [r[3] for r in rows if r[0] == y]; t = [r[2] for r in rows if r[0] == y]
    print(y, 'win min/max', min(w), max(w), 'total entries min/max', min(t), max(t), 'size MB max', max(r[6] for r in rows if r[0]==y)/1e6)
