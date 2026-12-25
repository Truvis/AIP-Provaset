import json, sys, re, collections
winre = re.compile(r'^(10\.0\.\d+\.\d+|6\.\d+\.\d+\.\d+)$')
path = sys.argv[1]
d = json.load(open(path, encoding='utf-8-sig'))
prods = {p['ProductID']: p for p in d['ProductTree']['FullProductName']}
vulns = d['Vulnerability']
pcount = collections.Counter()
titles = []
cna = collections.Counter()
wincves = []
for v in vulns:
    cve = v.get('CVE')
    hit = False
    for r in v.get('Remediations', []) or []:
        fb = r.get('FixedBuild')
        if fb and winre.match(fb.strip()):
            hit = True
            for pid in r.get('ProductID', []):
                pcount[prods.get(pid, {}).get('Value', pid)] += 1
    if hit:
        wincves.append(v)
        titles.append((cve, (v.get('Title') or {}).get('Value')))
        for n in v.get('Notes', []) or []:
            if n.get('Type') == 8 or n.get('Title') in ('Issuing CNA',):
                cna[n.get('Value')] += 1
print('win CVEs', len(wincves))
print('top products:')
for k, c in pcount.most_common(25): print('  ', c, k)
print('CNA:', cna.most_common(10))
import random
random.seed(1)
for t in random.sample(titles, 25): print('  ', t)
# title prefix
pref = collections.Counter()
for c, t in titles:
    pref[(t or '').split(' ')[0] + ' ' + ((t or '').split(' ')[1] if len((t or '').split(' '))>1 else '')] += 1
print(pref.most_common(20))
# note types
nt = collections.Counter()
for v in wincves[:50]:
    for n in v.get('Notes', []) or []:
        nt[(n.get('Type'), n.get('Title'))] += 1
print(nt)
