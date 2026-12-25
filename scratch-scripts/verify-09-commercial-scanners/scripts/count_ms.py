import sys, re
from bs4 import BeautifulSoup
html = open(sys.argv[1], 'rb').read()
soup = BeautifulSoup(html, 'lxml')
main = soup.find('main') or soup
# metadata
for m in soup.find_all('meta'):
    n = m.get('name') or m.get('property')
    if n and ('date' in n.lower() or 'updated' in n.lower()):
        print('META', n, m.get('content'))
t = soup.find('time')
print('TIME', t)
sections = []
cur = None
for el in main.find_all(['h2','h3','table']):
    if el.name in ('h2','h3'):
        cur = el.get_text(' ', strip=True)
    else:
        rows = el.find_all('tr')
        data = [r for r in rows if r.find('td')]
        sections.append((cur, len(data)))
tot = 0
for s, n in sections:
    print(f'{n:4d}  {s}')
    tot += n
print('sections with tables:', len(sections), 'total rows:', tot)
