import sys, re
from bs4 import BeautifulSoup
soup = BeautifulSoup(open(sys.argv[1],'rb').read(), 'lxml')
main = soup.find('main') or soup
rows=[]
for tb in main.find_all('table'):
    for r in tb.find_all('tr'):
        tds=r.find_all('td')
        if len(tds)>=2: rows.append(' | '.join(td.get_text(' ',strip=True) for td in tds))
pat = re.compile(sys.argv[2], re.I)
hits=[r for r in rows if pat.search(r)]
print(len(hits))
for h in hits: print(' ', h[:260])
