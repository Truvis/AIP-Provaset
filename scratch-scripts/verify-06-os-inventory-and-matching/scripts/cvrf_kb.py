import json, sys
path = sys.argv[1]; kbs = set(sys.argv[2:])
d = json.load(open(path, encoding='utf-8-sig'))
prods = {p['ProductID']: p.get('Value') for p in d['ProductTree']['FullProductName']}
for v in d['Vulnerability']:
    rs = [r for r in v.get('Remediations', []) or [] if (r.get('Description') or {}).get('Value') in kbs]
    if rs:
        print(v.get('CVE'), (v.get('Title') or {}).get('Value'), 'revs:', [(x.get('Number'), x.get('Date')) for x in v.get('RevisionHistory', [])][:4])
        allr = [( (r.get('Description') or {}).get('Value'), r.get('SubType'), r.get('FixedBuild'), r.get('Supercedence'), [prods.get(p) for p in r.get('ProductID', [])][:2]) for r in v.get('Remediations', []) if r.get('Type') == 2]
        for a in allr: 
            if '26100' in str(a[2]): print('    ', a)
