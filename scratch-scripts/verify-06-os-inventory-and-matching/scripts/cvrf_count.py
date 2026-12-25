import json, sys, re, collections
winre = re.compile(r'^(10\.0\.\d+\.\d+|6\.\d+\.\d+\.\d+)$')
for path in sys.argv[1:]:
    d = json.load(open(path, encoding='utf-8-sig'))
    vulns = d.get('Vulnerability', [])
    dt = d.get('DocumentTracking', {})
    print('==', path.split('/')[-1], 'ID', dt.get('Identification'), 'Initial', dt.get('InitialReleaseDate'), 'Current', dt.get('CurrentReleaseDate'))
    total = len(vulns)
    cves = set(v.get('CVE') for v in vulns)
    win = set()
    win_loose = set()
    sub = collections.Counter()
    type2 = 0
    car = collections.Counter()
    maxseq = 0
    six = 0
    for v in vulns:
        cve = v.get('CVE') or ''
        m = re.match(r'CVE-(\d{4})-(\d+)$', cve)
        if m:
            if len(m.group(2)) >= 6: six += 1
        for r in v.get('Remediations', []) or []:
            if r.get('Type') == 2:
                type2 += 1
                sub[r.get('SubType')] += 1
            fb = r.get('FixedBuild')
            if fb and winre.match(fb.strip()):
                win.add(cve)
            if fb and (fb.startswith('10.0.') or fb.startswith('6.')):
                win_loose.add(cve)
        for n in v.get('Notes', []) or []:
            if n.get('Title') == 'Customer Action Required':
                car[n.get('Value')] += 1
    prods = d.get('ProductTree', {}).get('FullProductName', [])
    cpe = sum(1 for p in prods if p.get('CPE'))
    print(' total entries', total, 'unique CVE', len(cves), 'six-digit ids', six)
    print(' CVEs with windows FixedBuild (strict)', len(win), '(loose)', len(win_loose))
    print(' type2 remediations', type2, dict(sub))
    print(' Customer Action Required', dict(car))
    print(' products', len(prods), 'with CPE', cpe)
