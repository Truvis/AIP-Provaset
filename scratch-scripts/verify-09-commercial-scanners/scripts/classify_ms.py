import sys, re, collections
from bs4 import BeautifulSoup
soup = BeautifulSoup(open(sys.argv[1],'rb').read(), 'lxml')
main = soup.find('main') or soup
rows=[]
for tb in main.find_all('table'):
    hdr=[th.get_text(' ',strip=True) for th in tb.find_all('th')]
    for r in tb.find_all('tr'):
        tds=r.find_all('td')
        if tds:
            rows.append(' | '.join(td.get_text(' ',strip=True) for td in tds))
print('rows',len(rows)); print('hdr',hdr)
cats=collections.Counter()
pat = {
 'detection/identification wording (incorrect/inaccurate/wrong detection, false positive, misidentif, mapped)': r'incorrect|inaccura|wrong|false positive|misidentif|mis-identif|mapp|normaliz|invalid version|detections? (of|for|under)|detection logic',
 'version wording': r'version',
 'added/defender support wording': r'added (microsoft )?defender vulnerability management support|added support|add(ed)? .*support',
 'CVE wording': r'CVE-\d{4}-\d+',
 'EOS / end of support': r'end[- ]of[- ](support|life)|EOS|EOL',
}
for r in rows:
    for k,p in pat.items():
        if re.search(p, r, re.I): cats[k]+=1
for k,v in cats.most_common(): print(v, round(100*v/len(rows),1), k)
import random
random.seed(7)
for r in random.sample(rows, 25): print('-', r[:220])
for q in ['WireGuard','Hotpatch','Postman']:
    print(q, [r[:200] for r in rows if q in r][:2])
