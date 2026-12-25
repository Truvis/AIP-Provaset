import sys, re, collections
from bs4 import BeautifulSoup
soup = BeautifulSoup(open(sys.argv[1],'rb').read(), 'lxml')
main = soup.find('main') or soup
rows=[]
for tb in main.find_all('table'):
    for r in tb.find_all('tr'):
        tds=r.find_all('td')
        if len(tds)>=2:
            rows.append(tds[1].get_text(' ',strip=True))
order = [
 ('added support / new coverage', r'^added (mdvm|microsoft defender vulnerability management|defender vulnerability management)? ?support|added .* support|now supports'),
 ("doesn't currently support / not supported", r"doesn.t currently support|not supported|no longer support|unsupported"),
 ('normalization', r'normali[sz]'),
 ('invalid path / excluding path or file evidence', r'invalid path|excluding .*path|excluding .*evidence|\.exe|\.dll'),
 ('invalid version / version', r'invalid version|version'),
 ('detected under another product / CPE mapping', r'detections? under|under [A-Z]|CPE|mapp'),
 ('mitigation / config check', r'mitigation|workaround|configur|registry|disabled|enabled'),
 ('end of support / EOS', r'end[- ]of[- ](support|life)|\bEOS\b|\bEOL\b'),
 ('specific CVE inaccuracy (generic)', r'CVE-\d{4}-\d+'),
 ('generic "fixed inaccuracy/incorrect detection in <product>"', r'inaccura|incorrect|improved|accuracy|false positive|wrong'),
]
c=collections.Counter(); ex=collections.defaultdict(list)
for r in rows:
    for k,p in order:
        if re.search(p, r, re.I):
            c[k]+=1; ex[k].append(r); break
    else:
        c['other']+=1; ex['other'].append(r)
for k,v in c.most_common(): print(v, f'{100*v/len(rows):.1f}%', k)
print('--- mitigation/config rows'); 
for r in ex['mitigation / config check']: print('  ', r[:230])
print('--- other'); 
for r in ex['other'][:15]: print('  ', r[:200])
